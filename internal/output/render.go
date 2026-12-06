package output

import (
	"fmt"
	"strings"
	"time"
)

// Command result statuses used in CmdResult.Status.
const (
	StatusOK        = "ok"
	StatusExit      = "exit"
	StatusTimeout   = "timeout"
	StatusSkipped   = "skipped"
	StatusCancelled = "cancelled"
	StatusDenied    = "denied"
	StatusError     = "error"
	StatusJob       = "job"
)

// tagCmdMax is the maximum length (in runes) of the command text in a tag.
const tagCmdMax = 60

// Header is the first line of a rendered result.
type Header struct {
	Host, Session, Cwd, Guard string
	Reconnected               bool
	TokEstimate               int
}

// CmdResult is one command of a call, with already shaped output.
type CmdResult struct {
	N        int
	ID, Cmd  string
	Status   string // ok|exit|timeout|skipped|cancelled|denied|error|job
	Exit     int
	Duration time.Duration
	// Stdout and Stderr are already shaped.
	Stdout, Stderr string
	// OutID, when set, is printed as [out:ID] on the tag line.
	OutID string
	// Note is free text, e.g. "denied: rm -rf is blocked", "job j3 started",
	// "expect failed: stdout does not contain \"active\"".
	Note string
}

// RenderOpts tunes Render.
type RenderOpts struct {
	// Quiet prints only failed commands in full, plus an `ok/total` summary.
	Quiet bool
	// ShowTiming prints the duration of every command, not only slow ones.
	ShowTiming bool
}

// success reports whether a command counts as fully successful: it ran,
// exited 0 and met its expectations (no note).
func (r *CmdResult) success() bool { return r.Status == StatusOK && r.Note == "" }

// Render builds the compact text sent to agents:
//
//	prod s1 cwd=/root [guard: readonly ast+bwrap] [reconnected] [~tok 840]
//	[1 df -h /] ok
//	/dev/md2 1.8T 12G 1.7T 1% /
//	[2 false] exit=1
//	[3 sleep 99] timeout 30s [out:o7]
//	stderr:
//	...
//
// Rules: exit 0 is "ok"; timing appears only above one second (or with
// ShowTiming); a command with an id is tagged [id] instead of [N cmd]; long
// commands are cut to 60 characters; stdout follows the tag as is; a
// non-empty stderr follows under a `stderr:` line (always labelled, also when
// stdout is empty, so the stream is never ambiguous). In Quiet mode successful
// commands are not printed: when every command succeeded the body is the
// single line `N/N ok`, otherwise the failed commands are printed in full
// followed by `K/N ok`. The header line is always printed.
func Render(h Header, rs []CmdResult, o RenderOpts) string {
	var lines []string
	if hl := renderHeader(h); hl != "" {
		lines = append(lines, hl)
	}
	okCount := 0
	for i := range rs {
		if rs[i].success() {
			okCount++
		}
	}
	for i := range rs {
		r := &rs[i]
		if o.Quiet && r.success() {
			continue
		}
		lines = append(lines, renderTag(r, o))
		if r.Stdout != "" {
			lines = append(lines, r.Stdout)
		}
		if r.Stderr != "" {
			lines = append(lines, "stderr:", r.Stderr)
		}
	}
	if o.Quiet && len(rs) > 0 {
		lines = append(lines, fmt.Sprintf("%d/%d ok", okCount, len(rs)))
	}
	return strings.Join(lines, "\n")
}

func renderHeader(h Header) string {
	var p []string
	if h.Host != "" {
		p = append(p, h.Host)
	}
	if h.Session != "" {
		p = append(p, h.Session)
	}
	if h.Cwd != "" {
		p = append(p, "cwd="+h.Cwd)
	}
	if h.Guard != "" {
		p = append(p, "[guard: "+h.Guard+"]")
	}
	if h.Reconnected {
		p = append(p, "[reconnected]")
	}
	if h.TokEstimate > 0 {
		p = append(p, fmt.Sprintf("[~tok %d]", h.TokEstimate))
	}
	return strings.Join(p, " ")
}

func renderTag(r *CmdResult, o RenderOpts) string {
	var sb strings.Builder
	if r.ID != "" {
		sb.WriteString("[" + r.ID + "]")
	} else {
		sb.WriteString(fmt.Sprintf("[%d %s]", r.N, tagCmd(r.Cmd)))
	}
	sb.WriteByte(' ')
	timed := false
	switch r.Status {
	case StatusOK:
		sb.WriteString("ok")
	case StatusExit:
		fmt.Fprintf(&sb, "exit=%d", r.Exit)
	case StatusTimeout:
		sb.WriteString("timeout")
		if r.Duration > 0 {
			sb.WriteString(" " + FormatDuration(r.Duration))
		}
		timed = true // the duration is already shown
	default:
		if r.Note == "" || !strings.HasPrefix(r.Note, r.Status) {
			sb.WriteString(r.Status)
			if r.Note != "" {
				sb.WriteString(": " + r.Note)
			}
		} else {
			sb.WriteString(r.Note)
		}
		if r.Duration > time.Second || (o.ShowTiming && r.Duration > 0) {
			sb.WriteString(" " + FormatDuration(r.Duration))
		}
		if r.OutID != "" {
			sb.WriteString(" [out:" + r.OutID + "]")
		}
		return sb.String()
	}
	if !timed && (r.Duration > time.Second || (o.ShowTiming && r.Duration > 0)) {
		sb.WriteString(" " + FormatDuration(r.Duration))
	}
	if r.Note != "" {
		sb.WriteString(" " + r.Note)
	}
	if r.OutID != "" {
		sb.WriteString(" [out:" + r.OutID + "]")
	}
	return sb.String()
}

// tagCmd shortens a command for a tag: whitespace (including newlines of
// multi-line scripts) is collapsed and the text cut to 60 runes.
func tagCmd(cmd string) string {
	s := strings.Join(strings.Fields(cmd), " ")
	return truncateRunes(s, tagCmdMax)
}

// FormatDuration formats d compactly: 0.04s, 1.5s, 30s, 1m30s.
func FormatDuration(d time.Duration) string {
	switch {
	case d < time.Second:
		return fmt.Sprintf("%.2fs", d.Seconds())
	case d < 10*time.Second:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Round(time.Second)/time.Second))
	}
	return d.Round(time.Second).String()
}
