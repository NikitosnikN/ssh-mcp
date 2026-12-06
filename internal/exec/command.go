package exec

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// cmdState is the raw outcome of one command before shaping.
type cmdState struct {
	idx         int
	cmd         core.Cmd
	status      string
	exit        int
	dur         time.Duration
	note        string
	expFail     string
	out         *output.Output
	jobID       string
	cwdSeen     bool
	newCwd      string
	reconnected bool
}

// failed reports whether the command counts as an error for on_error.
func (cs *cmdState) failed() bool { return cs.status != output.StatusOK }

// expectFor returns the assertion that applies to c.
func (ec *execCtx) expectFor(c core.Cmd) *core.Expect {
	if c.Expect != nil {
		return c.Expect
	}
	return ec.req.Expect
}

func (ec *execCtx) timeoutFor(c core.Cmd) time.Duration {
	if d, _ := parseDur("timeout", c.Timeout); d > 0 {
		return d
	}
	return ec.p.cmdTimeout
}

// script builds what is sent to the host for one command.
func (ec *execCtx) script(cwd, cmd string) string {
	s := session.Wrap(cwd, ec.p.env, cmd)
	if ec.wrap != nil {
		s = ec.wrap(s)
	}
	return s
}

// runOne executes one command and records its output in the store.
func (ec *execCtx) runOne(i int, c core.Cmd, cwd string) *cmdState {
	cs := &cmdState{idx: i, cmd: c, exit: -1}
	w := ec.sess.Store().NewOutput(output.Meta{
		Session: ec.sess.ID, Host: ec.sess.Host, Cmd: c.Cmd, Started: time.Now(),
	})
	filter := session.NewTrailerFilter(w.Stderr())

	ctx := ec.bctx
	if t := ec.timeoutFor(c); t > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ec.bctx, t)
		defer cancel()
	}
	start := time.Now()
	settle := ec.r.guardKill(ctx, ec.sess.Target, filter)
	res, err := ec.r.Pool.Exec(ctx, ec.sess.Target, sshpool.ExecRequest{
		Cmd:    ec.script(cwd, c.Cmd),
		Stdout: w.Stdout(),
		Stderr: filter,
	})
	cs.dur = time.Since(start) // excludes the remote kill below
	settle(err)
	_ = filter.Close()
	cs.reconnected = res.Reconnected
	cs.newCwd, cs.cwdSeen = filter.Cwd()

	switch {
	case err != nil:
		cs.status, cs.note = ec.classify(ctx, err)
	case res.Exit == 0:
		cs.status, cs.exit = output.StatusOK, 0
	default:
		cs.status, cs.exit = output.StatusExit, res.Exit
		if res.Signal != "" {
			cs.note = "signal " + res.Signal
		}
		if res.Exit == session.ExitCwdGone && cwd != "" && !cs.cwdSeen {
			cs.status = output.StatusError
			cs.note = fmt.Sprintf("cwd no longer exists: %s", cwd)
		}
	}
	if cs.status != output.StatusOK && cs.status != output.StatusExit {
		cs.cwdSeen = false
	}
	out, cerr := w.Close(cs.exit, cs.dur)
	if cerr != nil && cs.status == output.StatusOK {
		cs.status, cs.note = output.StatusError, "output store: "+cerr.Error()
	}
	cs.out = out
	ec.evalExpect(cs)
	return cs
}

// classify maps an Exec error to a status and note.
func (ec *execCtx) classify(cmdCtx context.Context, err error) (string, string) {
	switch {
	case errors.Is(err, sshpool.ErrConnectionLost):
		return output.StatusError, "connection lost; the command may or may not have completed"
	case ec.parent.Err() != nil:
		return output.StatusCancelled, "cancelled"
	case errors.Is(ec.total.Err(), context.DeadlineExceeded):
		return output.StatusTimeout, "total_timeout"
	case errors.Is(context.Cause(ec.bctx), errFailFast):
		return output.StatusCancelled, "fail_fast"
	case errors.Is(cmdCtx.Err(), context.DeadlineExceeded):
		return output.StatusTimeout, ""
	case errors.Is(err, sshpool.ErrClosed):
		return output.StatusError, "ssh pool closed"
	}
	return output.StatusError, err.Error()
}
