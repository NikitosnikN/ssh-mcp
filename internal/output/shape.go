package output

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// ShapeOpts configures Shape. Zero limits mean "unlimited".
type ShapeOpts struct {
	MaxLines int    // maximum lines of the result, including the omission marker
	MaxBytes int    // maximum bytes of the result (soft: the marker line may exceed it by a few bytes)
	OutID    string // stored output id, mentioned in the omission marker
	// CollapseTables squeezes alignment whitespace when the text looks tabular.
	CollapseTables bool
	// Dedupe folds consecutive identical lines into `line (×N)`.
	Dedupe bool
	// Redact replaces secrets with «redacted».
	Redact bool
	// KeepHeaders guarantees that the first line (usually a table header) is
	// never dropped by truncation, even with a tiny line/byte budget.
	KeepHeaders bool
}

// Shaped is the result of Shape.
type Shaped struct {
	Text string
	// Lines is the number of lines after cleaning and dedupe, before truncation.
	Lines int
	// OmittedLines is the number of those lines removed by truncation.
	OmittedLines int
	Truncated    bool
	RawBytes     int // size of the input
	Bytes        int // size of Text
}

// Shape turns raw command output into a compact text for the model.
//
// Pipeline: strip escapes/control chars → redact → collapse \r progress →
// collapse table whitespace → dedupe → head+tail truncation. Truncation keeps
// about 1/3 of the line budget at the head and 2/3 at the tail (errors and
// final status usually come last), joined by a `… N lines omitted [out:ID] …`
// marker. Over-long single lines are cut in the middle. Cuts never split a
// UTF-8 sequence.
func Shape(b []byte, o ShapeOpts) Shaped {
	lines := prepareLines(b, o)
	return finishShape(lines, -1, 0, len(b), o)
}

// prepareLines runs the per-line cleaning steps.
func prepareLines(b []byte, o ShapeOpts) []string {
	text := StripControl(string(b))
	if o.Redact {
		text = Redact(text)
	}
	lines := collapseBlank(splitLines(text))
	if o.CollapseTables && looksTabular(lines) {
		for i, l := range lines {
			lines[i] = collapseSpaces(l)
		}
	}
	if o.Dedupe {
		lines = dedupeLines(lines)
	}
	return lines
}

// finishShape truncates lines and builds the result. gapIdx (or -1) is the
// index of a pre-made omission marker line standing for gapLines lines that
// were never read into memory (see ShapeOutput).
func finishShape(lines []string, gapIdx, gapLines, rawBytes int, o ShapeOpts) Shaped {
	res := Shaped{RawBytes: rawBytes}
	res.Lines = len(lines)
	if gapIdx >= 0 {
		res.Lines += gapLines - 1
	}
	h, t := truncateLines(lines, o)
	n := len(lines)
	omitted := n - h - t
	out := make([]string, 0, h+t+1)
	out = append(out, lines[:h]...)
	if omitted > 0 {
		cnt := omitted
		if gapIdx >= h && gapIdx < n-t {
			cnt += gapLines - 1 // the gap marker itself is one of the omitted entries
		}
		out = append(out, omissionMarker(cnt, o.OutID))
		res.OmittedLines = cnt
		res.Truncated = true
	}
	out = append(out, lines[n-t:]...)
	if gapIdx >= 0 && (gapIdx < h || gapIdx >= n-t) {
		res.OmittedLines += gapLines
		res.Truncated = true
	}
	res.Text = strings.Join(out, "\n")
	res.Bytes = len(res.Text)
	return res
}

func dedupeLines(lines []string) []string {
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); {
		j := i + 1
		for j < len(lines) && lines[j] == lines[i] {
			j++
		}
		if n := j - i; n > 1 && lines[i] != "" {
			out = append(out, fmt.Sprintf("%s (×%d)", lines[i], n))
		} else {
			out = append(out, lines[i:j]...)
		}
		i = j
	}
	return out
}

func omissionMarker(n int, id string) string {
	if id == "" {
		return fmt.Sprintf("… %d lines omitted …", n)
	}
	return fmt.Sprintf("… %d lines omitted [out:%s] …", n, id)
}

func totalBytes(lines []string) int {
	n := 0
	for _, l := range lines {
		n += len(l) + 1
	}
	if n > 0 {
		n--
	}
	return n
}

// truncateLines applies MaxLines/MaxBytes in place (over-long lines are cut)
// and returns how many lines to keep at the head and at the tail. When
// h+t == len(lines) nothing is omitted.
func truncateLines(lines []string, o ShapeOpts) (h, t int) {
	if o.MaxBytes > 0 {
		capLongLines(lines, o.MaxBytes/2)
	}
	n := len(lines)
	overLines := o.MaxLines > 0 && n > o.MaxLines
	overBytes := o.MaxBytes > 0 && totalBytes(lines) > o.MaxBytes
	if !overLines && !overBytes {
		return n, 0
	}

	avail := n
	if o.MaxLines > 0 && o.MaxLines-1 < avail {
		avail = o.MaxLines - 1
	}
	if avail < 0 {
		avail = 0
	}
	headMax := avail / 3
	if o.KeepHeaders && n > 0 && headMax < 1 {
		headMax = 1
		if avail < 1 {
			avail = 1
		}
	}
	tailMax := avail - headMax

	byteBudget := -1
	headBudget, tailBudget := -1, -1
	if o.MaxBytes > 0 {
		byteBudget = max(0, o.MaxBytes-len(omissionMarker(n, o.OutID))-2)
		headBudget = byteBudget / 3
		if o.KeepHeaders && n > 0 && len(lines[0])+1 > headBudget {
			headBudget = len(lines[0]) + 1
		}
	}

	usedHead := 0
	for h < headMax && h < n {
		sz := len(lines[h]) + 1
		if headBudget >= 0 && usedHead+sz > headBudget {
			break
		}
		usedHead += sz
		h++
	}
	if byteBudget >= 0 {
		tailBudget = max(0, byteBudget-usedHead)
	}
	// Head lines that were not needed (short input head) go to the tail.
	tailMax += headMax - h
	usedTail := 0
	for t < tailMax && h+t < n {
		sz := len(lines[n-1-t]) + 1
		if tailBudget >= 0 && usedTail+sz > tailBudget {
			break
		}
		usedTail += sz
		t++
	}
	if h+t >= n {
		// The budget heuristics left nothing to omit although a limit was
		// exceeded (a marker line costs a line); drop a line so the marker is
		// truthful.
		if t > 0 {
			t--
		} else if h > 0 {
			h--
		}
	}
	return h, t
}

// capLongLines cuts the middle out of lines longer than limit bytes.
func capLongLines(lines []string, limit int) {
	if limit < 64 {
		limit = 64
	}
	for i, l := range lines {
		if len(l) <= limit {
			continue
		}
		mark := fmt.Sprintf("…[%d bytes cut]…", len(l)-limit)
		keep := max(limit-len(mark), 8)
		a := keep * 2 / 3
		lines[i] = cutPrefix(l, a) + mark + cutSuffix(l, keep-a)
	}
}

// cutPrefix returns at most n leading bytes of s without splitting a rune.
func cutPrefix(s string, n int) string {
	if n >= len(s) {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// cutSuffix returns at most n trailing bytes of s without splitting a rune.
func cutSuffix(s string, n int) string {
	if n >= len(s) {
		return s
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

// EstimateTokens estimates the token count of s (≈ bytes / 3.5, rounded up).
func EstimateTokens(s string) int {
	return (len(s)*2 + 6) / 7
}

// TruncateBytes cuts s to at most max bytes at a UTF-8 boundary, appending
// "…" when something was removed. max <= 0 returns s unchanged.
func TruncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	const ell = "…"
	if max <= len(ell) {
		return cutPrefix(s, max)
	}
	return cutPrefix(s, max-len(ell)) + ell
}
