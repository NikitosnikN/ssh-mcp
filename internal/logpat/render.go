package logpat

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Sort orders for RenderOptions.Sort.
const (
	SortSeverity = "severity" // highest level first, then count (default)
	SortCount    = "count"    // most frequent first
	SortTime     = "time"     // first appearance
)

// RenderOptions tunes Render.
type RenderOptions struct {
	Sort string // SortSeverity (default), SortCount or SortTime
	// MaxTemplates caps the printed clusters (0 = 40).
	MaxTemplates int
	// BudgetTokens caps the estimated size of the output (0 = unlimited).
	BudgetTokens int
	// MaxLine truncates single printed lines to this many runes (0 = 240).
	MaxLine int
	// Title is printed before the totals ("journal -u nginx"), may be empty.
	Title string
}

const (
	defaultMaxTemplates = 40
	defaultMaxLine      = 240
	rawContTail         = 3
)

// estimate is the same bytes/3.5 heuristic as output.EstimateTokens.
func estimate(s string) int { return (len(s)*2 + 6) / 7 }

// Render prints a grouped result as compact text:
//
//	1824 lines → 23 templates, 2 err, 5 warn (14:02–14:58)
//	×312 W sshd: Connection reset by <IP> port <NUM> [preauth]  (14:02–14:58)
//	E nginx: connect() failed (111: Connection refused) while connecting to upstream
//	… 14 more templates (96 lines)
//
// Clusters seen once are printed as their raw line. The input slice is not
// modified.
func Render(res Result, o RenderOptions) string {
	cl := append([]Cluster(nil), res.Clusters...)
	SortClusters(cl, o.Sort)
	maxT := o.MaxTemplates
	if maxT <= 0 {
		maxT = defaultMaxTemplates
	}
	maxLine := o.MaxLine
	if maxLine <= 0 {
		maxLine = defaultMaxLine
	}

	var sb strings.Builder
	head := Header(res)
	if o.Title != "" {
		head = o.Title + ": " + head
	}
	sb.WriteString(head)
	used := estimate(head)

	shown, hidden := 0, 0
	for i := range cl {
		line := renderCluster(&cl[i], maxLine)
		cost := estimate(line) + 1
		// Reserve room for the trailer.
		if shown >= maxT || (o.BudgetTokens > 0 && used+cost > o.BudgetTokens-12 && shown > 0) {
			for j := i; j < len(cl); j++ {
				hidden += cl[j].Lines
			}
			break
		}
		sb.WriteByte('\n')
		sb.WriteString(line)
		used += cost
		shown++
	}
	if hidden > 0 {
		fmt.Fprintf(&sb, "\n… %d more templates (%d lines)", len(cl)-shown, hidden)
	}
	return sb.String()
}

// Header is the totals line.
func Header(res Result) string {
	var p []string
	lines := fmt.Sprintf("%d lines", res.Lines)
	if res.Lines == 1 {
		lines = "1 line"
	}
	n := len(res.Clusters)
	p = append(p, fmt.Sprintf("%s → %d %s", lines, n, plural(n, "template", "templates")))
	if e := res.ByLevel[LevelError.String()] + res.ByLevel[LevelCrit.String()]; e > 0 {
		p = append(p, fmt.Sprintf("%d err", e))
	}
	if w := res.ByLevel[LevelWarn.String()]; w > 0 {
		p = append(p, fmt.Sprintf("%d warn", w))
	}
	s := strings.Join(p, ", ")
	if res.First != "" {
		s += " (" + span(res.First, res.Last) + ")"
	}
	if res.Dropped > 0 {
		s += fmt.Sprintf(", %d below level filter", res.Dropped)
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// span prints "14:02–14:58"; the date is kept only when it differs.
func span(first, last string) string {
	if first == last || last == "" {
		return first
	}
	fd, fc, _ := strings.Cut(first, " ")
	ld, lc, ok := strings.Cut(last, " ")
	if fc != "" && ok && fd == ld {
		return first + "–" + lc
	}
	return first + "–" + last
}

// renderCluster prints one cluster line (plus an indented key line).
func renderCluster(c *Cluster, maxLine int) string {
	if c.Count == 1 {
		return renderSingle(c, maxLine)
	}
	tpl, key, _ := strings.Cut(c.Template, " ⏎ ")
	var sb strings.Builder
	fmt.Fprintf(&sb, "×%d ", c.Count)
	if t := c.Level.Short(); t != "" {
		sb.WriteString(t + " ")
	}
	if c.Source != "" && c.Source != "access" {
		sb.WriteString(c.Source + ": ")
	}
	sb.WriteString(trunc(tpl, maxLine))
	if c.First != "" {
		sb.WriteString("  (" + span(c.First, c.Last) + ")")
	}
	if key != "" {
		sb.WriteString("\n    ↳ " + trunc(key, maxLine))
	}
	return sb.String()
}

// renderSingle prints a lone record raw, with the tail of its continuation
// lines (the exception line of a traceback is last).
func renderSingle(c *Cluster, maxLine int) string {
	var sb strings.Builder
	if t := c.Level.Short(); t != "" {
		sb.WriteString(t + " ")
	}
	sb.WriteString(trunc(c.Example, maxLine))
	if n := len(c.Cont); n > 0 {
		from := 0
		if n > rawContTail {
			from = n - rawContTail
			fmt.Fprintf(&sb, "\n    … %d lines", from)
		}
		for _, l := range c.Cont[from:] {
			sb.WriteString("\n    " + trunc(strings.TrimSpace(l), maxLine))
		}
	}
	return sb.String()
}

// trunc cuts s to n runes in the middle-less form "head…".
func trunc(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}
