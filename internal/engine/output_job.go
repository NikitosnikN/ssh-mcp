package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	iexec "github.com/NikitosnikN/ssh-mcp/internal/exec"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
)

// Output answers slice/grep/jq queries over a stored command output.
func (e *Engine) Output(_ context.Context, c core.Caller, req core.OutputRequest) (*core.Response, error) {
	if req.ID == "" {
		return nil, core.Errf(core.ErrBadRequest, "output id required")
	}
	o, err := e.store.Get(req.ID)
	if err != nil {
		return nil, err
	}
	if !e.visible(c, o.Session) || !hostAllowed(c, o.Host) {
		return nil, core.Errf(core.ErrNotFound, "output %s not found", req.ID)
	}
	text, err := output.Query(o, req, e.cfg.Defaults.Output.MaxLines)
	if err != nil {
		return nil, core.Errf(core.ErrBadRequest, "%v", err)
	}
	return &core.Response{Text: text}, nil
}

// jobFor loads a job the caller may touch.
func (e *Engine) jobFor(c core.Caller, id string) (*iexec.Job, error) {
	if id == "" {
		return nil, core.Errf(core.ErrBadRequest, "job id required")
	}
	j, err := e.runner.Jobs().Get(id)
	if err != nil {
		return nil, err
	}
	if !e.visible(c, j.Session) || !hostAllowed(c, j.Host) {
		return nil, core.Errf(core.ErrNotFound, "job %s not found", id)
	}
	return j, nil
}

// Job reads, waits for, kills and lists background jobs.
func (e *Engine) Job(ctx context.Context, c core.Caller, req core.JobRequest) (*core.Response, error) {
	jobs := e.runner.Jobs()
	switch req.Action {
	case "list", "":
		return e.jobList(ctx, c, req.Session)
	case "read":
		if _, err := e.jobFor(c, req.ID); err != nil {
			return nil, err
		}
		r, err := jobs.Read(ctx, req.ID)
		if err != nil {
			return nil, coreErr(err)
		}
		return jobResponse(r), nil
	case "wait":
		if _, err := e.jobFor(c, req.ID); err != nil {
			return nil, err
		}
		var d time.Duration
		if req.Timeout != "" {
			var err error
			if d, err = time.ParseDuration(req.Timeout); err != nil || d < 0 {
				return nil, core.Errf(core.ErrBadRequest, "invalid timeout %q (e.g. 30s)", req.Timeout)
			}
		}
		r, err := jobs.Wait(ctx, req.ID, d)
		if err != nil {
			return nil, coreErr(err)
		}
		return jobResponse(r), nil
	case "kill":
		j, err := e.jobFor(c, req.ID)
		if err != nil {
			return nil, err
		}
		e.log(c, audit.Record{Action: "job", Host: j.Host, Session: j.Session, Cmd: j.Cmd, Decision: "kill " + j.ID})
		if err := jobs.Kill(ctx, req.ID); err != nil {
			return nil, coreErr(err)
		}
		return &core.Response{Text: "killed " + req.ID}, nil
	}
	return nil, core.Errf(core.ErrBadRequest, "invalid job action %q (read | wait | kill | list)", req.Action)
}

func jobResponse(r *iexec.ReadResult) *core.Response {
	text := r.Text
	if text == "" {
		text = fmt.Sprintf("[%s] %s", r.ID, r.Status)
	}
	return &core.Response{Text: text, Data: r, Failed: r.Finished() && r.Status == iexec.JobDone && r.Exit != 0}
}

func (e *Engine) jobList(ctx context.Context, c core.Caller, sid string) (*core.Response, error) {
	if sid != "" {
		if _, err := e.lookupSession(c, sid); err != nil {
			return nil, err
		}
	}
	var lines []string
	var kept []iexec.JobInfo
	for _, j := range e.runner.Jobs().List(ctx, sid) {
		if !e.visible(c, j.Session) || !hostAllowed(c, j.Host) {
			continue
		}
		kept = append(kept, j)
		st := j.Status
		if st == iexec.JobDone {
			st = fmt.Sprintf("done exit=%d", j.Exit)
		}
		lines = append(lines, fmt.Sprintf("%s %s %s %s: %s", j.ID, j.Session, j.Host, st, oneLine(j.Cmd)))
	}
	if len(lines) == 0 {
		return &core.Response{Text: "no jobs"}, nil
	}
	return &core.Response{Text: strings.Join(lines, "\n"), Data: kept}, nil
}

// oneLine collapses whitespace and cuts long commands for listings.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 60 {
		s = string(r[:59]) + "…"
	}
	return s
}
