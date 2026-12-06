package engine

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// condTarget returns the target string shown for a condition.
func condTarget(kind string, c core.WaitCond) string {
	switch kind {
	case core.WaitPort:
		return strconv.Itoa(c.Port)
	case core.WaitTCP:
		return c.TCP
	case core.WaitHTTP:
		return c.HTTP
	case core.WaitService:
		return c.Service
	case core.WaitFile:
		return c.File
	case core.WaitLog:
		return c.Log
	case core.WaitUnit:
		return c.Unit
	case core.WaitCmd:
		return c.Cmd
	case core.WaitJob:
		return c.Job
	case core.WaitProcess:
		return c.Process
	}
	return ""
}

// condLabel is the human label of a condition: "port 8080", "file /x absent".
// An http condition is labelled by its URL alone.
func condLabel(r core.WaitCondResult, c core.WaitCond) string {
	t := r.Target
	if r.Kind == core.WaitCmd {
		t = oneLine(t)
	}
	s := r.Kind + " " + t
	if r.Kind == core.WaitHTTP {
		s = t
	}
	if r.Absent {
		s += " absent"
	}
	if r.Kind == core.WaitService && c.State != "" && c.State != "active" {
		s += "=" + c.State
	}
	return s
}

// condLine renders one result: "✓ http://x/health 200", "✗ service nginx: activating".
func condLine(r core.WaitCondResult, c core.WaitCond) string {
	label := condLabel(r, c)
	if r.Met {
		switch r.Kind {
		case core.WaitHTTP, core.WaitJob:
			if r.Value != "" {
				return "✓ " + label + " " + r.Value
			}
		case core.WaitLog, core.WaitUnit:
			if r.Value != "" {
				return "✓ " + label + ": " + r.Value
			}
		}
		return "✓ " + label
	}
	s := "✗ " + label
	if r.Value != "" {
		s += ": " + r.Value
	}
	if r.Kind == core.WaitHTTP && c.Status != 0 {
		s += " (want " + strconv.Itoa(c.Status) + ")"
	}
	return s
}

// fmtDur formats d compactly: 12.4s, 1m2.3s.
func fmtDur(d time.Duration) string {
	if d >= time.Minute {
		return d.Round(100 * time.Millisecond).String()
	}
	return strconv.FormatFloat(d.Seconds(), 'f', 1, 64) + "s"
}

// fmtTimeout formats a requested timeout the way users type it: 60s, 2.5s.
func fmtTimeout(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', -1, 64) + "s"
}

// renderWait builds the one-line-per-condition response text.
func renderWait(p *waitPlan, r *core.WaitResult) string {
	var sb strings.Builder
	elapsed := time.Duration(r.ElapsedMS) * time.Millisecond
	switch r.Status {
	case core.WaitOK:
		fmt.Fprintf(&sb, "wait ok %s (%s)", fmtDur(elapsed), r.Mode)
	case core.WaitTimeout:
		fmt.Fprintf(&sb, "wait timeout %s (%s): %d/%d met", fmtTimeout(time.Duration(r.TimeoutMS)*time.Millisecond), r.Mode, r.Met, r.Total)
	default:
		fmt.Fprintf(&sb, "wait %s %s (%s): %d/%d met", r.Status, fmtDur(elapsed), r.Mode, r.Met, r.Total)
	}
	for i, cr := range r.Conditions {
		sb.WriteString("\n" + condLine(cr, p.conds[i]))
	}
	return sb.String()
}
