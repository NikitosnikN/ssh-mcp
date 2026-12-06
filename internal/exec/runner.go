// Package exec runs command batches on sessions: sequential or parallel
// execution with timeouts and fail-fast semantics, output shaping and
// assertions, and background jobs.
package exec

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

const defaultMaxParallel = 8

var errFailFast = errors.New("fail_fast")

// Runner executes batches. The zero value of the unexported fields is ready
// to use, so a literal Runner{Pool, Store, Defaults} works.
type Runner struct {
	Pool     *sshpool.Pool
	Store    *output.Store
	Defaults config.Defaults

	jobsOnce sync.Once
	jobs     *Jobs
}

// Result is the outcome of one Run call.
type Result struct {
	Header      output.Header
	Cmds        []output.CmdResult
	Text        string // rendered with output.Render
	OK          int    // commands that fully succeeded
	NFailed     int    // commands that ran and failed (exit, timeout, error, expect)
	Reconnected bool
	Failed      bool // any command did not succeed (including skipped/cancelled)
	Quiet       bool
}

// Render re-renders Text from Header and Cmds, e.g. after the caller set
// Header.Guard.
func (r *Result) Render() string {
	r.Text = output.Render(r.Header, r.Cmds, output.RenderOpts{Quiet: r.Quiet})
	return r.Text
}

// Jobs returns the background job manager of the runner.
func (r *Runner) Jobs() *Jobs {
	r.jobsOnce.Do(func() {
		if r.jobs == nil {
			r.jobs = NewJobs(r.Pool, r.Defaults)
		}
	})
	return r.jobs
}

// plan holds the validated parameters of a call.
type plan struct {
	cmdTimeout time.Duration
	total      time.Duration
	failFast   bool
	maxLines   int
	cwd        string
	cwdPinned  bool // req.Cwd overrides the session cwd: do not persist changes
	env        map[string]string
	maxPar     int
}

func parseDur(field, s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		n, e2 := strconv.Atoi(s)
		if e2 != nil {
			return 0, core.Errf(core.ErrBadRequest, "invalid %s %q (e.g. 30s)", field, s)
		}
		d = time.Duration(n) * time.Second
	}
	if d < 0 {
		return 0, core.Errf(core.ErrBadRequest, "invalid %s %q: negative", field, s)
	}
	return d, nil
}

func (r *Runner) plan(sess *session.Session, req core.RunRequest) (*plan, error) {
	if len(req.Cmds) == 0 {
		return nil, core.Errf(core.ErrBadRequest, "no commands")
	}
	for i, c := range req.Cmds {
		if c.Cmd == "" {
			return nil, core.Errf(core.ErrBadRequest, "command %d is empty", i+1)
		}
		if _, err := parseDur("timeout", c.Timeout); err != nil {
			return nil, err
		}
	}
	p := &plan{maxPar: r.Defaults.MaxParallel, maxLines: req.MaxLines}
	var err error
	if p.cmdTimeout, err = parseDur("timeout", req.Timeout); err != nil {
		return nil, err
	}
	if p.cmdTimeout == 0 {
		p.cmdTimeout = r.Defaults.CommandTimeout.D()
	}
	if p.total, err = parseDur("total_timeout", req.TotalTimeout); err != nil {
		return nil, err
	}
	switch req.OnError {
	case "", core.OnErrorContinue:
	case core.OnErrorFailFast:
		p.failFast = true
	default:
		return nil, core.Errf(core.ErrBadRequest, "invalid on_error %q (continue | fail_fast)", req.OnError)
	}
	if p.maxLines <= 0 {
		p.maxLines = r.Defaults.Output.MaxLines
	}
	if p.maxPar <= 0 {
		p.maxPar = defaultMaxParallel
	}
	for k := range req.Env {
		if !session.ValidEnvKey(k) {
			return nil, core.Errf(core.ErrBadRequest, "invalid env name %q", k)
		}
	}
	sess.MergeEnv(req.Env)
	p.env = sess.Env()
	p.cwd = sess.Cwd()
	if req.Cwd != "" {
		p.cwd, p.cwdPinned = req.Cwd, true
	}
	return p, nil
}

// execCtx is the shared state of one batch execution.
type execCtx struct {
	r      *Runner
	sess   *session.Session
	req    core.RunRequest
	p      *plan
	wrap   func(string) string
	parent context.Context
	total  context.Context
	bctx   context.Context
	cancel context.CancelCauseFunc
}

// Run executes a batch on sess. wrap, when non-nil, transforms the final
// script (sandbox wrapper). Errors are returned only for invalid requests;
// per-command failures are part of the Result.
func (r *Runner) Run(ctx context.Context, sess *session.Session, req core.RunRequest, wrap func(string) string) (*Result, error) {
	p, err := r.plan(sess, req)
	if err != nil {
		return nil, err
	}
	sess.Begin()
	defer sess.End()

	ec := &execCtx{r: r, sess: sess, req: req, p: p, wrap: wrap, parent: ctx}
	var states []*cmdState
	if req.Background {
		states, err = r.startJobs(ctx, ec)
		if err != nil {
			return nil, err
		}
	} else {
		ec.total = ctx
		var cancelTotal context.CancelFunc = func() {}
		if p.total > 0 {
			ec.total, cancelTotal = context.WithTimeout(ctx, p.total)
		}
		defer cancelTotal()
		ec.bctx, ec.cancel = context.WithCancelCause(ec.total)
		defer ec.cancel(nil)
		if req.Parallel && len(req.Cmds) > 1 {
			states = ec.runParallel()
		} else {
			states = ec.runSequential()
		}
	}
	return r.finish(ec, states), nil
}

func (ec *execCtx) runSequential() []*cmdState {
	cmds := ec.req.Cmds
	states := make([]*cmdState, len(cmds))
	cwd := ec.p.cwd
	stop := false
	for i, c := range cmds {
		if stop || ec.bctx.Err() != nil {
			states[i] = ec.notRun(i, c, output.StatusSkipped)
			continue
		}
		cs := ec.runOne(i, c, cwd)
		states[i] = cs
		if cs.cwdSeen {
			cwd = cs.newCwd
			if !ec.p.cwdPinned {
				ec.sess.SetCwd(cwd)
			}
		}
		if cs.failed() && ec.p.failFast {
			stop = true
		}
	}
	return states
}

func (ec *execCtx) runParallel() []*cmdState {
	cmds := ec.req.Cmds
	states := make([]*cmdState, len(cmds))
	sem := make(chan struct{}, ec.p.maxPar)
	var wg sync.WaitGroup
	for i, c := range cmds {
		select {
		case sem <- struct{}{}:
		case <-ec.bctx.Done():
		}
		if ec.bctx.Err() != nil {
			states[i] = ec.notRun(i, c, output.StatusCancelled)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			cs := ec.runOne(i, c, ec.p.cwd)
			states[i] = cs
			if cs.failed() && ec.p.failFast {
				ec.cancel(errFailFast)
			}
		}()
	}
	wg.Wait()
	return states
}

// notRun builds the state of a command that never started.
func (ec *execCtx) notRun(i int, c core.Cmd, status string) *cmdState {
	cs := &cmdState{idx: i, cmd: c, status: status, exit: -1}
	switch {
	case errors.Is(context.Cause(ec.bctx), errFailFast):
		cs.note = "fail_fast"
	case ec.parent.Err() == nil && ec.total.Err() != nil:
		cs.note = "total_timeout"
	case ec.parent.Err() != nil:
		cs.note = "cancelled"
	}
	return cs
}
