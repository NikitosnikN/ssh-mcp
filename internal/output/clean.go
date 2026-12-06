// Package output implements output storage, shaping and rendering for
// ssh-mcp: per-session output stores, the shaping pipeline that keeps results
// token-efficient, the `output` tool queries, command compactors, diffs, the
// compact text result format and assertions. It has no SSH dependency.
package output

import (
	"strings"
	"unicode/utf8"
)

// StripControl removes ANSI/OSC escape sequences and control characters from
// s. Tab, newline and carriage return are kept (CR is handled by the line
// splitter). Invalid UTF-8 bytes and C1 control runes are dropped.
func StripControl(s string) string {
	clean := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0x7f || c >= 0x80 || (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == 0x1b:
			i = skipEscape(s, i)
		case c < 0x20:
			if c == '\t' || c == '\n' || c == '\r' {
				b.WriteByte(c)
			}
			i++
		case c == 0x7f:
			i++
		case c < 0x80:
			b.WriteByte(c)
			i++
		default:
			r, size := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && size == 1 {
				i++
				continue
			}
			if r >= 0x80 && r <= 0x9f {
				i += size
				continue
			}
			b.WriteString(s[i : i+size])
			i += size
		}
	}
	return b.String()
}

// skipEscape returns the index just after the escape sequence that starts at
// s[i] (an ESC byte). Unterminated string sequences stop at a newline so that
// a stray ESC never swallows the rest of the output.
func skipEscape(s string, i int) int {
	if i+1 >= len(s) {
		return len(s)
	}
	switch s[i+1] {
	case '[': // CSI: params 0x30-0x3f, intermediates 0x20-0x2f, final 0x40-0x7e
		for j := i + 2; j < len(s); j++ {
			if s[j] >= 0x40 && s[j] <= 0x7e {
				return j + 1
			}
			if s[j] < 0x20 || s[j] > 0x3f {
				if s[j] >= 0x20 && s[j] <= 0x2f {
					continue
				}
				return j // malformed, resume at the offending byte
			}
		}
		return len(s)
	case ']', 'P', 'X', '^', '_': // OSC, DCS, SOS, PM, APC: until BEL or ST
		for j := i + 2; j < len(s); j++ {
			switch s[j] {
			case 0x07:
				return j + 1
			case 0x1b:
				if j+1 < len(s) && s[j+1] == '\\' {
					return j + 2
				}
				return j
			case '\n':
				return j
			}
		}
		return len(s)
	case '(', ')', '*', '+', '#', '%': // charset designation and similar: ESC x y
		if i+2 < len(s) {
			return i + 3
		}
		return len(s)
	default:
		return i + 2
	}
}

// splitLines splits s into lines. A trailing "\r" (CRLF) is dropped and for
// lines with embedded carriage returns (progress bars) only the last
// non-empty segment is kept. Trailing whitespace is trimmed.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	raw := strings.Split(s, "\n")
	if raw[len(raw)-1] == "" {
		raw = raw[:len(raw)-1]
	}
	out := make([]string, len(raw))
	for i, l := range raw {
		out[i] = cleanLine(l)
	}
	return out
}

// cleanLine applies the CR rules and trims trailing whitespace of one line.
func cleanLine(l string) string {
	if strings.IndexByte(l, '\r') >= 0 {
		l = strings.TrimRight(l, "\r")
		if k := strings.LastIndexByte(l, '\r'); k >= 0 {
			// keep the last non-empty segment
			segs := strings.Split(l, "\r")
			l = ""
			for j := len(segs) - 1; j >= 0; j-- {
				if strings.TrimSpace(segs[j]) != "" {
					l = segs[j]
					break
				}
			}
		}
	}
	return strings.TrimRight(l, " \t")
}

// collapseBlank squeezes runs of blank lines into one and trims blank lines at
// both ends.
func collapseBlank(lines []string) []string {
	out := lines[:0:0]
	for _, l := range lines {
		if l == "" && (len(out) == 0 || out[len(out)-1] == "") {
			continue
		}
		out = append(out, l)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out
}

// looksTabular reports whether lines look like column-aligned output: at
// least three lines (and half of the non-empty ones) with two or more gaps of
// two or more spaces after the leading indentation.
func looksTabular(lines []string) bool {
	multi, nonEmpty := 0, 0
	for _, l := range lines {
		t := strings.TrimLeft(l, " \t")
		if t == "" {
			continue
		}
		nonEmpty++
		if countGaps(t) >= 2 {
			multi++
		}
	}
	return multi >= 3 && multi*2 >= nonEmpty
}

func countGaps(s string) int {
	n, run := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			run++
			if run == 2 {
				n++
			}
		} else {
			run = 0
		}
	}
	return n
}

// collapseSpaces replaces runs of two or more spaces by one space, leaving
// the leading indentation untouched.
func collapseSpaces(l string) string {
	if !strings.Contains(l, "  ") {
		return l
	}
	k := 0
	for k < len(l) && (l[k] == ' ' || l[k] == '\t') {
		k++
	}
	var b strings.Builder
	b.Grow(len(l))
	b.WriteString(l[:k])
	prevSpace := false
	for i := k; i < len(l); i++ {
		if l[i] == ' ' {
			if prevSpace {
				continue
			}
			prevSpace = true
		} else {
			prevSpace = false
		}
		b.WriteByte(l[i])
	}
	return b.String()
}
