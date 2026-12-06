package exec

import (
	"context"

	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
)

// jobScript is the script of a background command: cd/env preamble and the
// command, without the cwd trailer (a job does not move the session cwd).
func (ec *execCtx) jobScript(cmd string) string {
	s := session.Prefix(ec.p.cwd, ec.p.env) + cmd
	if ec.wrap != nil {
		s = ec.wrap(s)
	}
	return s
}

// startJobs starts every command of the request as a background job.
func (r *Runner) startJobs(ctx context.Context, ec *execCtx) ([]*cmdState, error) {
	jobs := r.Jobs()
	states := make([]*cmdState, len(ec.req.Cmds))
	for i, c := range ec.req.Cmds {
		cs := &cmdState{idx: i, cmd: c, exit: -1, status: output.StatusOK}
		states[i] = cs
		j, err := jobs.Start(ctx, ec.sess, c.Cmd, ec.jobScript(c.Cmd))
		if err != nil {
			cs.status, cs.note = output.StatusError, err.Error()
			continue
		}
		cs.jobID = j.ID
		if j.Channel {
			cs.note = "channel-bound (lost on disconnect)"
		}
	}
	return states, nil
}
