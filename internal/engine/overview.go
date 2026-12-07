package engine

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/facts"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

const factsTTL = 60 * time.Second

type factsEntry struct {
	f  *facts.Facts
	at time.Time
}

// poolExecer runs trusted probes on a session's host, bypassing the guard.
type poolExecer struct {
	pool *sshpool.Pool
	t    *sshpool.Target
}

func (p poolExecer) Exec(ctx context.Context, cmd string, stdout, stderr io.Writer) (int, error) {
	res, err := p.pool.Exec(ctx, p.t, sshpool.ExecRequest{Cmd: cmd, Stdout: stdout, Stderr: stderr})
	return res.Exit, err
}

// Overview returns a compact host health snapshot, cached for a minute per host.
func (e *Engine) Overview(ctx context.Context, c core.Caller, req core.OverviewRequest) (*core.Response, error) {
	sess, err := e.resolveSession(c, req.Host, req.Session)
	if err != nil {
		return nil, err
	}
	sess.Begin()
	defer sess.End()
	sess.Touch()

	f, err := e.hostFacts(ctx, sess)
	if err != nil {
		return nil, coreErr(err)
	}
	e.log(c, audit.Record{Action: "overview", Host: sess.Host, Session: sess.ID, Mode: sess.Mode()})

	var sb strings.Builder
	sb.WriteString(sess.Host + " " + sess.ID)
	if m := effectiveMode(c, sess, false); m == core.ModeReadonly {
		sb.WriteString(" [guard: " + guardTag(e.bwrapKnown(sess, f)) + "]")
	} else {
		sb.WriteString(" [mode: " + m + "]")
	}
	sb.WriteString("\n" + f.Render())
	return &core.Response{Text: sb.String(), Data: f}, nil
}

// hostFacts returns cached facts or collects fresh ones. Facts also feed
// the bwrap probe cache.
func (e *Engine) hostFacts(ctx context.Context, sess *session.Session) (*facts.Facts, error) {
	now := e.now()
	e.mu.Lock()
	ent, ok := e.factsCache[sess.Host]
	e.mu.Unlock()
	if ok && now.Sub(ent.at) < factsTTL {
		return ent.f, nil
	}
	f, err := facts.Collect(ctx, poolExecer{e.pool, sess.Target})
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.factsCache[sess.Host] = factsEntry{f: f, at: now}
	if _, probed := e.probes[sess.Host]; !probed {
		// Facts only see the binary; a real probe still decides on first
		// readonly use unless bwrap is absent altogether.
		if !f.Bwrap {
			e.probes[sess.Host] = &probeEntry{ok: false}
		}
	}
	e.mu.Unlock()
	return f, nil
}

// bwrapKnown reports whether readonly runs on sess's host use bwrap.
func (e *Engine) bwrapKnown(sess *session.Session, f *facts.Facts) bool {
	if h, _ := e.cfg.Host(sess.Host); h.Readonly.Sandbox == "none" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if p, ok := e.probes[sess.Host]; ok {
		return p.ok
	}
	return f.Bwrap
}
