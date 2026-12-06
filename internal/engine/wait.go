package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	iexec "github.com/NikitosnikN/ssh-mcp/internal/exec"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// Causes used to stop the sub-waits of one call early.
var (
	errWaitEarly   = errors.New("wait satisfied")
	errWaitJobDead = errors.New("job can no longer finish")
)

// Wait blocks until the conditions hold on the host or the timeout passes.
// Everything except job conditions is checked by one script running on the
// host over a single SSH channel; job conditions use the engine's job table.
func (e *Engine) Wait(ctx context.Context, c core.Caller, req core.WaitRequest) (*core.Response, error) {
	p, err := planWait(req)
	if err != nil {
		return nil, err
	}
	sess, err := e.resolveSession(c, req.Host, req.Session)
	if err != nil {
		return nil, err
	}
	for i := range p.conds {
		if p.kind(i) == core.WaitJob {
			if _, err := e.jobFor(c, p.conds[i].Job); err != nil {
				return nil, badWaitJob(i+1, err)
			}
		}
	}
	mode := effectiveMode(c, sess, false)

	var wrap func(string) string
	sandbox := false
	if mode == core.ModeReadonly && p.hasRemote() {
		if sandbox, err = e.sandbox(ctx, sess); err != nil {
			return nil, err
		}
		if sandbox {
			wrap = bwrapWrap
		}
	}
	if resp := e.waitGuard(c, sess, mode, sandbox, p); resp != nil {
		return resp, nil
	}

	sess.Begin()
	defer sess.End()
	res := e.runWait(ctx, sess, p, wrap)
	if res.err != nil {
		return nil, res.err
	}
	text := renderWait(p, res.out)
	if mode == core.ModeReadonly {
		text += "\n[guard: " + guardTag(sandbox) + "]"
	}
	e.auditWait(c, sess, mode, p, res.out)
	return &core.Response{Text: text, Data: res.out, Failed: res.out.Status != core.WaitOK}, nil
}

func badWaitJob(n int, err error) error {
	var ce *core.Error
	if errors.As(err, &ce) {
		return &core.Error{Code: ce.Code, Msg: fmt.Sprintf("for[%d]: %s", n, ce.Msg)}
	}
	return err
}

// waitGuard checks every user-supplied cmd condition. Confirmation is not
// possible during a wait, so Confirm counts as Deny. It returns the denial
// response, or nil when all commands are allowed.
func (e *Engine) waitGuard(c core.Caller, sess *session.Session, mode string, sandbox bool, p *waitPlan) *core.Response {
	var lines []string
	for i, cd := range p.conds {
		if p.kind(i) != core.WaitCmd {
			continue
		}
		d := e.guard.Check(cd.Cmd, mode, sandbox)
		if d.Verdict == Allow {
			continue
		}
		reason := describe(d)
		if d.Verdict == Confirm {
			reason = "needs confirmation, which wait cannot ask for: " + reason
		}
		lines = append(lines, fmt.Sprintf("✗ cmd %s: denied: %s", oneLine(cd.Cmd), reason))
		e.log(c, audit.Record{
			Action: "wait", Host: sess.Host, Session: sess.ID, Mode: mode, Cmd: cd.Cmd,
			Decision: Deny.String(), Reason: reason,
		})
	}
	if len(lines) == 0 {
		return nil
	}
	text := "wait denied: nothing was checked\n" + strings.Join(lines, "\n")
	return &core.Response{Text: text, IsError: true, Failed: true, Data: map[string]any{"denied": lines}}
}

type waitOutcome struct {
	out *core.WaitResult
	err error
}

// runWait executes the remote script and the job waiters concurrently.
func (e *Engine) runWait(ctx context.Context, sess *session.Session, p *waitPlan, wrap func(string) string) waitOutcome {
	start := time.Now()
	stopCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	jobCtx, cancelJobs := context.WithDeadline(stopCtx, start.Add(p.timeout))
	defer cancelJobs()

	results := make([]core.WaitCondResult, len(p.conds))
	for i, cd := range p.conds {
		k := p.kind(i)
		results[i] = core.WaitCondResult{Kind: k, Target: condTarget(k, cd), Absent: cd.Absent}
	}

	var wg sync.WaitGroup
	var remoteErr error
	if p.hasRemote() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			obs, err := e.execWaitScript(stopCtx, sess, p, wrap)
			if err != nil {
				remoteErr = err
				stop(err)
				return
			}
			anyMet := false
			for i := range p.conds {
				if !p.remote(i) {
					continue
				}
				o := obs[i]
				results[i].Met, results[i].Value = o.met, o.val
				anyMet = anyMet || o.met
			}
			if p.any && anyMet {
				stop(errWaitEarly)
			}
		}()
	}
	for i := range p.conds {
		if p.remote(i) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			met, dead, val := e.waitJob(jobCtx, p.conds[i].Job, p.interval)
			results[i].Met, results[i].Value = met, val
			switch {
			case met && p.any:
				stop(errWaitEarly)
			case dead && !p.any:
				stop(errWaitJobDead)
			}
		}()
	}
	wg.Wait()

	cause := context.Cause(stopCtx)
	if remoteErr != nil && ctx.Err() == nil {
		return waitOutcome{err: remoteErr}
	}
	out := &core.WaitResult{
		Mode: p.modeName(), ElapsedMS: time.Since(start).Milliseconds(),
		TimeoutMS: p.timeout.Milliseconds(), Total: len(results), Conditions: results,
	}
	for _, r := range results {
		if r.Met {
			out.Met++
		}
	}
	switch {
	case (p.any && out.Met > 0) || (!p.any && out.Met == out.Total):
		out.Status = core.WaitOK
	case ctx.Err() != nil:
		out.Status = core.WaitCancelled
	case errors.Is(cause, errWaitJobDead):
		out.Status = core.WaitFailed
	default:
		out.Status = core.WaitTimeout
	}
	return waitOutcome{out: out}
}

// execWaitScript runs the generated script and parses its report. The
// script gets a short grace beyond the timeout to print its final status.
func (e *Engine) execWaitScript(ctx context.Context, sess *session.Session, p *waitPlan, wrap func(string) string) (map[int]waitObs, error) {
	cmd := session.Prefix(sess.Cwd(), sess.Env()) + "exec sh -s"
	if wrap != nil {
		cmd = wrap(cmd)
	}
	ectx, cancel := context.WithTimeout(ctx, p.timeout+waitGrace)
	defer cancel()
	var so, se bytes.Buffer
	res, err := e.pool.Exec(ectx, sess.Target, sshpool.ExecRequest{
		Cmd: cmd, Stdin: strings.NewReader(buildWaitScript(p)), Stdout: &so, Stderr: &limitBuf{b: &se, max: 4096},
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil // cancelled by the caller or by an early stop: not a failure
		}
		return nil, coreErr(err)
	}
	obs, problem := parseWaitOutput(so.String())
	switch res.Exit {
	case 0, 1:
		return obs, nil
	case session.ExitCwdGone:
		return nil, core.Errf(core.ErrBadRequest, "session cwd no longer exists: %s", sess.Cwd())
	case 3:
		if problem == "" {
			problem = "invalid request"
		}
		return nil, core.Errf(core.ErrBadRequest, "%s", problem)
	}
	return nil, core.Errf(core.ErrInternal, "wait script failed on host (exit %d): %s",
		res.Exit, strings.TrimSpace(se.String()))
}

// limitBuf caps what is kept of a stream.
type limitBuf struct {
	b   *bytes.Buffer
	max int
}

func (l *limitBuf) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); room > 0 {
		l.b.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// waitJob polls the job table until job id finishes or ctx ends. dead
// reports a job that ended without finishing normally (killed or lost).
func (e *Engine) waitJob(ctx context.Context, id string, interval time.Duration) (met, dead bool, val string) {
	jobs := e.runner.Jobs()
	val = "running"
	for {
		info, err := jobs.Info(ctx, id)
		switch {
		case err != nil:
			if ctx.Err() == nil {
				val = "status unavailable"
			}
		case info.Status == iexec.JobDone:
			return true, false, "exit=" + strconv.Itoa(info.Exit)
		case info.Status == iexec.JobKilled || info.Status == iexec.JobLost:
			return false, true, info.Status
		default:
			val = info.Status
		}
		select {
		case <-ctx.Done():
			return false, false, val
		case <-time.After(interval):
		}
	}
}

func (e *Engine) auditWait(c core.Caller, sess *session.Session, mode string, p *waitPlan, r *core.WaitResult) {
	labels := make([]string, len(r.Conditions))
	for i, cr := range r.Conditions {
		labels[i] = condLabel(cr, p.conds[i])
	}
	rec := audit.Record{
		Action: "wait", Host: sess.Host, Session: sess.ID, Mode: mode,
		Cmd: strings.Join(labels, ", "), Decision: Allow.String(), DurationMS: r.ElapsedMS,
	}
	if r.Status != core.WaitOK {
		rec.Error = r.Status
	}
	e.log(c, rec)
}
