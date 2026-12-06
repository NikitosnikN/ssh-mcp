package engine

import (
	"context"
	"io"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// probeCmd checks that bwrap exists and actually works (AppArmor may forbid
// user namespaces even when the binary is installed).
const probeCmd = `command -v bwrap >/dev/null && bwrap --ro-bind / / --dev /dev --proc /proc true`

const probeTimeout = 20 * time.Second

// probeEntry is a cached bwrap probe result.
type probeEntry struct{ ok bool }

// Guard tags shown in result headers and overview.
const (
	guardBwrap = "readonly ast+bwrap"
	guardAST   = "readonly ast"
)

// bwrapWrap runs a prepared script inside the read-only sandbox. The script
// carries its own cd/export preamble, so the directory change happens inside
// the sandbox, after the mounts exist.
func bwrapWrap(script string) string {
	return "bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run/user" +
		" --die-with-parent -- bash -c " + session.Quote(script)
}

// sandbox reports whether readonly commands on sess's host run under bwrap.
// The probe runs once per host and is cached.
func (e *Engine) sandbox(ctx context.Context, sess *session.Session) (bool, error) {
	setting := e.cfg.Hosts[sess.Host].Readonly.Sandbox
	if setting == "none" {
		return false, nil
	}
	e.mu.Lock()
	p, cached := e.probes[sess.Host]
	e.mu.Unlock()
	if !cached {
		pctx, cancel := context.WithTimeout(ctx, probeTimeout)
		defer cancel()
		res, err := e.pool.Exec(pctx, sess.Target, sshpool.ExecRequest{
			Cmd: probeCmd, Stdout: io.Discard, Stderr: io.Discard,
		})
		if err != nil {
			return false, coreErr(err)
		}
		p = &probeEntry{ok: res.Exit == 0}
		e.mu.Lock()
		e.probes[sess.Host] = p
		e.mu.Unlock()
	}
	if setting == "bwrap" && !p.ok {
		return false, core.Errf(core.ErrForbidden,
			"readonly on host %s requires bwrap (readonly.sandbox: bwrap) but it is missing or not working", sess.Host)
	}
	return p.ok, nil
}

// guardTag is the header label of a readonly run.
func guardTag(sandbox bool) string {
	if sandbox {
		return guardBwrap
	}
	return guardAST
}
