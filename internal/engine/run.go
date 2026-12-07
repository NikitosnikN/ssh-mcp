package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	iexec "github.com/NikitosnikN/ssh-mcp/internal/exec"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
)

// Run executes a command batch. The whole batch is checked by the guard
// before anything runs.
func (e *Engine) Run(ctx context.Context, c core.Caller, req core.RunRequest) (*core.Response, error) {
	if len(req.Cmds) == 0 {
		return nil, core.Errf(core.ErrBadRequest, "no commands")
	}
	sess, err := e.resolveSession(c, req.Host, req.Session)
	if err != nil {
		return nil, err
	}
	mode := effectiveMode(c, sess, req.Readonly)

	sandbox := false
	var wrap func(string) string
	if mode == core.ModeReadonly {
		if sandbox, err = e.sandbox(ctx, sess); err != nil {
			return nil, err
		}
		if sandbox {
			wrap = bwrapWrap
		}
	}

	decisions := make([]GuardDecision, len(req.Cmds))
	var denied, confirms []int
	for i, cm := range req.Cmds {
		d := e.guard.Check(cm.Cmd, mode, sandbox)
		decisions[i] = d
		switch d.Verdict {
		case Deny:
			denied = append(denied, i)
		case Confirm:
			confirms = append(confirms, i)
		}
	}
	hdr := output.Header{Host: sess.Host, Session: sess.ID, Cwd: sess.Cwd()}
	if mode == core.ModeReadonly {
		hdr.Guard = guardTag(sandbox)
	}

	if len(denied) > 0 {
		e.auditPreflight(c, sess, mode, req.Cmds, decisions)
		return e.denyResponse(hdr, req.Cmds, decisions, denied), nil
	}
	if len(confirms) > 0 {
		key := batchKey(c, sess.ID, mode, req.Cmds)
		if req.ConfirmToken == "" {
			e.auditPreflight(c, sess, mode, req.Cmds, decisions)
			return e.confirmResponse(key, hdr, req.Cmds, decisions, confirms), nil
		}
		if !e.consumeToken(req.ConfirmToken, key) {
			return nil, core.Errf(core.ErrForbidden, "confirm_token is invalid, expired, already used or issued for a different batch")
		}
	}

	res, err := e.runner.Run(ctx, sess, req, wrap)
	if err != nil {
		return nil, err
	}
	if hdr.Guard != "" {
		res.Header.Guard = hdr.Guard
		res.Render()
	}
	e.auditRun(c, sess, mode, req, decisions, res)
	return &core.Response{Text: res.Text, Data: res, Failed: res.Failed}, nil
}

// denyResponse renders a denied batch: nothing was executed.
func (e *Engine) denyResponse(h output.Header, cmds []core.Cmd, ds []GuardDecision, denied []int) *core.Response {
	isDenied := map[int]bool{}
	for _, i := range denied {
		isDenied[i] = true
	}
	rs := make([]output.CmdResult, len(cmds))
	for i, cm := range cmds {
		r := output.CmdResult{N: i + 1, ID: cm.ID, Cmd: cm.Cmd, Exit: -1}
		if isDenied[i] {
			r.Status, r.Note = output.StatusDenied, describe(ds[i])
		} else {
			r.Status, r.Note = output.StatusSkipped, "not run: batch denied"
		}
		rs[i] = r
	}
	text := output.Render(h, rs, output.RenderOpts{})
	return &core.Response{Text: text, IsError: true, Failed: true, Data: map[string]any{"denied": denied}}
}

// confirmResponse asks the caller to confirm a batch of risky commands.
func (e *Engine) confirmResponse(key string, h output.Header, cmds []core.Cmd, ds []GuardDecision, confirms []int) *core.Response {
	tok := e.issueToken(key)
	rs := make([]output.CmdResult, len(cmds))
	isConfirm := map[int]bool{}
	for _, i := range confirms {
		isConfirm[i] = true
	}
	var reasons, shown []string
	for i, cm := range cmds {
		r := output.CmdResult{N: i + 1, ID: cm.ID, Cmd: cm.Cmd, Exit: -1}
		if isConfirm[i] {
			r.Status, r.Note = output.StatusDenied, "needs confirmation: "+describe(ds[i])
			reasons = append(reasons, ds[i].Reason)
			shown = append(shown, cmdShown(ds[i], cm))
		} else {
			r.Status, r.Note = output.StatusSkipped, "not run: waiting for confirmation"
		}
		rs[i] = r
	}
	text := output.Render(h, rs, output.RenderOpts{}) +
		fmt.Sprintf("\nconfirm_token=%s (valid %d min, single use)", tok, int(confirmTTL.Minutes()))
	return &core.Response{
		Text: text, IsError: true,
		Confirm: &core.ConfirmRequest{
			Token: tok, Reason: strings.Join(reasons, "; "), Command: strings.Join(shown, " ; "),
		},
	}
}

// cmdShown is the command line the user confirms. The guard's Cmd is only
// the offending command name, which says too little on its own.
func cmdShown(d GuardDecision, cm core.Cmd) string {
	if cm.Cmd != "" || d.Cmd == "" {
		return cm.Cmd
	}
	return d.Cmd
}

// describe renders a decision as "reason (suggestion)".
func describe(d GuardDecision) string {
	s := d.Reason
	if s == "" {
		s = d.Rule
	}
	if d.Suggestion != "" {
		s += "; " + d.Suggestion
	}
	return s
}

func (e *Engine) auditPreflight(c core.Caller, sess *session.Session, mode string, cmds []core.Cmd, ds []GuardDecision) {
	for i, cm := range cmds {
		if ds[i].Verdict == Allow {
			continue
		}
		e.log(c, audit.Record{
			Action: "run", Host: sess.Host, Session: sess.ID, Mode: mode, Cmd: cm.Cmd,
			Decision: ds[i].Verdict.String(), Reason: ds[i].Reason,
		})
	}
}

func (e *Engine) auditRun(c core.Caller, sess *session.Session, mode string, req core.RunRequest, ds []GuardDecision, res *iexec.Result) {
	for i, cm := range req.Cmds {
		r := audit.Record{
			Action: "run", Host: sess.Host, Session: sess.ID, Mode: mode, Cmd: cm.Cmd,
			Decision: ds[i].Verdict.String(),
		}
		if req.Background {
			r.Action = "job"
		}
		if i < len(res.Cmds) {
			cr := res.Cmds[i]
			r.DurationMS = cr.Duration.Milliseconds()
			r.ShapedBytes = int64(len(cr.Stdout) + len(cr.Stderr))
			r.Output = cr.OutID
			switch cr.Status {
			case output.StatusOK:
				zero := 0
				r.Exit = &zero
			case output.StatusExit:
				x := cr.Exit
				r.Exit = &x
			case output.StatusError, output.StatusTimeout, output.StatusCancelled, output.StatusSkipped:
				r.Error = cr.Status
				if cr.Note != "" {
					r.Error += ": " + cr.Note
				}
			}
		}
		e.log(c, r)
	}
}
