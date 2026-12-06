package exec

import (
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/output"
)

const (
	// maxFullRead bounds how much stdout is loaded for expect/jq/since_last.
	maxFullRead = 16 << 20
	// compactMax bounds the stdout the compactors look at.
	compactMax = 1 << 20
)

// item is a command whose output is prepared for shaping.
type item struct {
	cs    *cmdState
	src   func(so output.ShapeOpts) output.Shaped
	errSh output.Shaped
	outSh output.Shaped
	has   bool
	notes []string
}

func (r *Runner) finish(ec *execCtx, states []*cmdState) *Result {
	items := make([]*item, len(states))
	for i, cs := range states {
		items[i] = r.prepare(ec, cs)
	}
	r.applyBudget(ec, items)

	res := &Result{Quiet: ec.req.Quiet}
	for i, it := range items {
		cs := it.cs
		cr := output.CmdResult{
			N: i + 1, ID: cs.cmd.ID, Cmd: cs.cmd.Cmd,
			Status: cs.status, Duration: cs.dur,
			Stdout: it.outSh.Text, Stderr: it.errSh.Text,
		}
		if cs.status == output.StatusExit {
			cr.Exit = cs.exit
		}
		if cs.jobID != "" {
			cr.Status = output.StatusJob
			cr.Note = "job " + cs.jobID + " started"
			if cs.note != "" {
				cr.Note += "; " + cs.note
			}
		} else {
			cr.Note = joinNotes(cs, it.notes)
		}
		if cs.out != nil && (it.outSh.Truncated || it.errSh.Truncated) {
			cr.OutID = cs.out.ID
		}
		res.Cmds = append(res.Cmds, cr)
		res.Reconnected = res.Reconnected || cs.reconnected
		switch {
		case cs.jobID != "":
			res.OK++
		case !cs.failed():
			res.OK++
		case cs.status == output.StatusSkipped || cs.status == output.StatusCancelled:
			res.Failed = true
		default:
			res.NFailed++
		}
	}
	res.Failed = res.Failed || res.NFailed > 0
	res.Header = output.Header{
		Host: ec.sess.Host, Session: ec.sess.ID, Cwd: ec.sess.Cwd(),
		Reconnected: res.Reconnected,
	}
	res.Render()
	res.Header.TokEstimate = output.EstimateTokens(res.Text)
	res.Render()
	return res
}

func joinNotes(cs *cmdState, more []string) string {
	var parts []string
	if cs.note != "" {
		parts = append(parts, cs.note)
	}
	if cs.expFail != "" {
		parts = append(parts, "expect failed: "+cs.expFail)
	}
	parts = append(parts, more...)
	return strings.Join(parts, "; ")
}

// prepare applies jq, since_last and compactors to a command's stdout and
// returns the shaping closure.
func (r *Runner) prepare(ec *execCtx, cs *cmdState) *item {
	it := &item{cs: cs}
	o := cs.out
	if o == nil {
		return it
	}
	var text []byte
	custom := false
	wantJQ, wantDiff := cs.cmd.JQ != "", ec.req.SinceLast
	wantCompact := !ec.req.Raw && !wantJQ && !wantDiff && o.StdoutBytes <= compactMax
	if (wantJQ || wantDiff) && o.StdoutBytes > maxFullRead {
		it.notes = append(it.notes, "stdout too large for jq/since_last")
		wantJQ, wantDiff = false, false
	}
	if wantJQ || wantDiff || wantCompact {
		full, err := o.Stdout()
		switch {
		case err != nil:
			it.notes = append(it.notes, "read output: "+err.Error())
		case wantJQ:
			text, custom = r.applyJQ(cs, full, it)
		case wantDiff:
			if prev, ok := ec.sess.Prev(cs.cmd.Cmd); ok {
				text, custom = []byte(output.Diff(prev, string(full))), true
			}
			ec.sess.SetPrev(cs.cmd.Cmd, string(full))
		case wantCompact:
			if b, ok := output.Compact(cs.cmd.Cmd, full); ok {
				text, custom = b, true
			}
		}
	}
	base := ec.shapeOpts(o.ID, ec.p.maxLines, int(r.Defaults.Output.MaxBytes))
	it.src = func(so output.ShapeOpts) output.Shaped {
		if custom {
			return output.Shape(text, so)
		}
		sh, err := o.ShapeStream(output.StreamStdout, so)
		if err != nil {
			return output.Shaped{Text: "read output: " + err.Error()}
		}
		return sh
	}
	it.errSh, _ = o.ShapeStream(output.StreamStderr, base)
	it.outSh = it.src(base)
	it.has = true
	return it
}

func (r *Runner) applyJQ(cs *cmdState, full []byte, it *item) ([]byte, bool) {
	vals, err := output.RunJQ(full, cs.cmd.JQ)
	if err == nil {
		var s string
		if s, err = output.FormatJQ(vals); err == nil {
			return []byte(s), true
		}
	}
	it.notes = append(it.notes, "jq: "+err.Error())
	return nil, false
}

func (ec *execCtx) shapeOpts(outID string, maxLines, maxBytes int) output.ShapeOpts {
	return output.ShapeOpts{
		MaxLines: maxLines, MaxBytes: maxBytes, OutID: outID, Redact: true,
		CollapseTables: !ec.req.Raw, Dedupe: !ec.req.Raw, KeepHeaders: !ec.req.Raw,
	}
}

// applyBudget splits the per-call token budget (budget_tokens, else the
// configured per-call byte cap) over the commands and re-shapes the ones
// that do not fit.
func (r *Runner) applyBudget(ec *execCtx, items []*item) {
	budget := ec.req.BudgetTokens
	if budget <= 0 && r.Defaults.Output.MaxTotal > 0 {
		budget = int(int64(r.Defaults.Output.MaxTotal) * 2 / 7)
	}
	if budget <= 0 {
		return
	}
	sizes := make([]int, len(items))
	for i, it := range items {
		if it.has {
			sizes[i] = it.outSh.Bytes
		}
	}
	limits := output.SplitBudget(budget, sizes)
	for i, it := range items {
		if !it.has || limits[i] >= sizes[i] {
			continue
		}
		so := ec.shapeOpts(it.cs.out.ID, ec.p.maxLines, limits[i])
		it.outSh = it.src(so)
	}
}
