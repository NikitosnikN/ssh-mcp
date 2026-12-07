package engine

import (
	"fmt"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/logpat"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
)

// logOutcome is the parsed result of one read.
type logOutcome struct {
	recs    []logpat.Record
	next    logCursor
	hasNext bool
	rotated bool
}

// processLogs parses the raw stdout of a read and derives the next cursor.
// It is pure so the parsers can be tested with fixtures.
func processLogs(p *logPlan, out string, cur *logCursor) logOutcome {
	var oc logOutcome
	popts := logpat.Options{Docker: p.kind == srcDocker, Redact: output.Redact}
	var body string
	switch p.kind {
	case srcFile:
		st, rest := splitFileOutput(out)
		body = rest
		if st.ok {
			oc.hasNext = true
			oc.next = logCursor{inode: st.id, offset: st.size}
			oc.rotated = cur != nil && cur.inode != "" && (cur.inode != st.id || st.size < cur.offset)
		}
	case srcDocker:
		lines := strings.Split(out, "\n")
		since := ""
		if cur != nil {
			since = cur.stamp
		}
		kept, last := dropSeenDocker(lines, since)
		body = strings.Join(kept, "\n")
		if last != "" {
			oc.hasNext, oc.next = true, logCursor{stamp: last}
		}
	default:
		cursor, rest := journalCursor(out)
		body = rest
		if cursor == "" && cur != nil {
			cursor = cur.journal // nothing new: keep the position
		}
		if cursor != "" {
			oc.hasNext, oc.next = true, logCursor{journal: cursor}
		}
	}
	oc.recs = logpat.ParseLines(strings.Split(body, "\n"), popts)
	return oc
}

// renderLogs builds the response text and data.
func (e *Engine) renderLogs(sess *session.Session, p *logPlan, mode string, sandbox bool, oc logOutcome, rr logsRead) *core.Response {
	d := &LogsData{Source: p.label(), Rotated: oc.rotated, Output: rr.outID}
	var body string
	switch {
	case len(oc.recs) == 0:
		d.NoNew = p.req.SinceLast
		body = "no log lines"
		if p.req.SinceLast {
			body = "no new lines"
		}
		if p.level > logpat.LevelUnknown || p.grep != "" {
			body += " matching the filter"
		}
		if rr.stderr != "" {
			body += "\nstderr: " + output.TruncateBytes(rr.stderr, 300)
		}
	case p.req.Grouped():
		gopt := logpat.GroupOptions{Merge: true, MinLevel: p.level}
		res := logpat.Group(oc.recs, gopt)
		d.Lines, d.Records, d.Dropped, d.Clusters = res.Lines, res.Records, res.Dropped, res.Clusters
		body = logpat.Render(res, logpat.RenderOptions{
			Sort: p.req.Sort, MaxTemplates: p.req.MaxTemplates, BudgetTokens: e.logsBudget(p),
		})
		if len(res.Clusters) == 0 {
			body = fmt.Sprintf("no lines at level %s or above (%d lines below the filter)", p.level, res.Dropped)
		}
	default:
		body = e.rawLogs(p, oc, d)
	}
	if rr.trunc > 0 {
		body += fmt.Sprintf("\n(read stopped at %d MiB; narrow it with since, lines or grep)", maxLogBytes>>20)
	}

	hdr := []string{sess.Host, sess.ID, "logs", p.label()}
	if p.since != "" {
		hdr = append(hdr, "since "+p.since)
	}
	if p.level > logpat.LevelUnknown {
		hdr = append(hdr, "level>="+p.level.String())
	}
	if p.grep != "" {
		hdr = append(hdr, "grep "+output.TruncateBytes(p.grep, 40))
	}
	if oc.rotated {
		hdr = append(hdr, "(rotated)")
	}
	line := strings.Join(hdr, " ")
	if mode == core.ModeReadonly {
		line += " [guard: " + guardTag(sandbox) + "]"
	}
	if rr.outID != "" && len(oc.recs) > 0 {
		line += " [out:" + rr.outID + "]"
	}
	return &core.Response{Text: line + "\n" + body, Data: d}
}

// logsBudget is the template budget in tokens: the request's, else the
// configured per-call byte cap.
func (e *Engine) logsBudget(p *logPlan) int {
	if p.req.BudgetTokens > 0 {
		return p.req.BudgetTokens
	}
	if mt := e.cfg.Defaults.Output.MaxTotal; mt > 0 {
		return int(int64(mt) * 2 / 7)
	}
	return 0
}

// rawLogs shapes the (level-filtered) tail without clustering.
func (e *Engine) rawLogs(p *logPlan, oc logOutcome, d *LogsData) string {
	var sb strings.Builder
	for i := range oc.recs {
		r := &oc.recs[i]
		if p.level > logpat.LevelUnknown && !r.Level.AtLeast(p.level) {
			d.Dropped++
			continue
		}
		d.Records++
		d.Lines += r.Lines
		sb.WriteString(r.Text())
		sb.WriteByte('\n')
	}
	so := output.ShapeOpts{
		MaxLines: e.cfg.Defaults.Output.MaxLines, OutID: d.Output, Redact: true,
		Dedupe: true, KeepHeaders: false,
	}
	if b := e.logsBudget(p); b > 0 {
		so.MaxBytes = b * 7 / 2
	}
	sh := output.Shape([]byte(sb.String()), so)
	if sh.Text == "" {
		return fmt.Sprintf("no lines at level %s or above (%d lines below the filter)", p.level, d.Dropped)
	}
	return sh.Text
}
