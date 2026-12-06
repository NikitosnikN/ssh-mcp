package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/logpat"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// logsTimeoutMin is the floor of the remote read timeout.
const logsTimeoutMin = 30 * time.Second

// LogsData is Response.Data of a logs call.
type LogsData struct {
	Source   string           `json:"source"`
	Lines    int              `json:"lines"`
	Records  int              `json:"records"`
	Dropped  int              `json:"dropped,omitempty"` // below the level filter
	Rotated  bool             `json:"rotated,omitempty"`
	NoNew    bool             `json:"no_new,omitempty"`
	Output   string           `json:"output,omitempty"` // stored output id
	Clusters []logpat.Cluster `json:"clusters,omitempty"`
}

// Logs summarizes journald, a log file or a docker container: clustered
// templates with counts instead of raw lines, level filtering, and a
// since_last cursor for incremental reads. The raw text is stored as an
// output so `output` can grep or slice it later.
func (e *Engine) Logs(ctx context.Context, c core.Caller, req core.LogsRequest) (*core.Response, error) {
	p, err := planLogs(req)
	if err != nil {
		return nil, err
	}
	sess, err := e.resolveSession(c, req.Host, req.Session)
	if err != nil {
		return nil, err
	}
	mode := effectiveMode(c, sess, false)
	var wrap func(string) string
	sandbox := false
	if mode == core.ModeReadonly {
		if sandbox, err = e.sandbox(ctx, sess); err != nil {
			return nil, err
		}
		if sandbox {
			wrap = bwrapWrap
		}
	}
	// The read is an allowlisted command, but the guard still decides.
	check := checkCmd(p)
	if d := e.guard.Check(check, mode, sandbox); d.Verdict != Allow {
		reason := describe(d)
		if d.Verdict == Confirm {
			reason = "needs confirmation, which logs cannot ask for: " + reason
		}
		e.log(c, audit.Record{Action: "logs", Host: sess.Host, Session: sess.ID, Mode: mode,
			Cmd: check, Decision: d.Verdict.String(), Reason: d.Reason})
		return &core.Response{Text: "logs denied: " + reason, IsError: true, Failed: true}, nil
	}

	sess.Begin()
	defer sess.End()
	var cur *logCursor
	if req.SinceLast {
		cur = e.logs.get(sess.ID, p)
	}
	rr, err := e.readLogs(ctx, sess, p, cur, wrap)
	rec := audit.Record{Action: "logs", Host: sess.Host, Session: sess.ID, Mode: mode,
		Cmd: check, Decision: Allow.String(), DurationMS: rr.dur.Milliseconds(), RawBytes: int64(len(rr.stdout)), Output: rr.outID}
	if err != nil {
		rec.Error = err.Error()
		e.log(c, rec)
		return nil, err
	}
	if rr.fail != "" {
		rec.Error = rr.fail
		e.log(c, rec)
		return &core.Response{Text: rr.fail, IsError: true, Failed: true}, nil
	}

	oc := processLogs(p, rr.stdout, cur)
	if req.SinceLast && oc.hasNext {
		e.logs.set(sess.ID, p, oc.next)
	}
	resp := e.renderLogs(sess, p, mode, sandbox, oc, rr)
	rec.ShapedBytes = int64(len(resp.Text))
	e.log(c, rec)
	return resp, nil
}

// logsRead is the outcome of the remote read.
type logsRead struct {
	stdout string
	stderr string
	outID  string
	dur    time.Duration
	trunc  int    // bytes dropped over the in-memory cap
	fail   string // non-empty: the read failed, this is the error text
}

// readLogs runs the read on the host and stores its output.
func (e *Engine) readLogs(ctx context.Context, sess *session.Session, p *logPlan, cur *logCursor, wrap func(string) string) (logsRead, error) {
	var inner string
	switch p.kind {
	case srcFile:
		inner = buildFileCmd(p, cur)
	case srcDocker:
		inner = buildDockerCmd(p, cur)
	default:
		inner = buildJournalCmd(p, cur)
	}
	// The generated script is POSIX sh whatever the login shell is.
	script := session.Wrap(sess.Cwd(), sess.Env(), "sh -c "+shq(inner))
	if wrap != nil {
		script = wrap(script)
	}

	w := sess.Store().NewOutput(output.Meta{
		Session: sess.ID, Host: sess.Host, Cmd: "logs " + p.label(), Started: time.Now(),
	})
	so := &capBuf{max: maxLogBytes}
	se := &capBuf{max: 4096}
	filter := session.NewTrailerFilter(io.MultiWriter(w.Stderr(), se))

	timeout := max(e.cfg.Defaults.CommandTimeout.D(), logsTimeoutMin)
	ectx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sess.Touch()
	res, err := e.pool.Exec(ectx, sess.Target, sshpool.ExecRequest{Cmd: script, Stdout: so, Stderr: filter})
	_ = filter.Close()
	rr := logsRead{stdout: string(so.b), stderr: strings.TrimSpace(string(se.b)), outID: w.ID(), dur: res.Duration, trunc: so.dropped}

	if err != nil {
		_, _ = w.Close(-1, res.Duration)
		if ctx.Err() == nil && errors.Is(ectx.Err(), context.DeadlineExceeded) {
			return rr, core.Errf(core.ErrInternal, "logs read timed out after %s; narrow it with since, lines or grep", timeout)
		}
		return rr, coreErr(err)
	}
	if res.Exit != 0 {
		_, _ = w.Close(res.Exit, res.Duration)
		msg := rr.stderr
		if msg == "" || p.kind == srcDocker { // docker merges stderr into stdout
			msg = strings.TrimSpace(rr.stdout)
		}
		if res.Exit == session.ExitCwdGone {
			msg = "session cwd no longer exists: " + sess.Cwd()
		}
		rr.fail = fmt.Sprintf("logs %s failed (exit %d): %s", p.label(), res.Exit, output.TruncateBytes(msg, 400))
		return rr, nil
	}
	// Journal output is stored as readable lines (not JSON); the rest as is.
	stored := rr.stdout
	if p.kind == srcJournal || p.kind == srcUnit {
		_, body := journalCursor(rr.stdout)
		recs := logpat.ParseLines(strings.Split(body, "\n"), logpat.Options{})
		stored, _ = readableJournal(recs)
	} else if p.kind == srcFile {
		_, stored = splitFileOutput(rr.stdout)
	}
	_, _ = w.Stdout().Write([]byte(stored))
	if _, cerr := w.Close(0, res.Duration); cerr != nil {
		rr.outID = ""
	}
	return rr, nil
}
