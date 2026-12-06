// Package logpat turns log lines into compact summaries: it detects levels,
// masks variable tokens, groups lines into templates and renders the result.
// It is pure (no I/O) so it can be used by the logs tool and by the overview.
package logpat

import (
	"regexp"
	"strings"
)

// Level is a log severity. The numeric order is the severity order.
type Level int

const (
	LevelUnknown Level = iota
	LevelTrace
	LevelDebug
	LevelInfo
	LevelNotice
	LevelWarn
	LevelError
	LevelCrit // fatal, panic, alert, emerg, crit
)

var levelNames = [...]string{"unknown", "trace", "debug", "info", "notice", "warn", "error", "crit"}

func (l Level) String() string {
	if l < 0 || int(l) >= len(levelNames) {
		return "unknown"
	}
	return levelNames[l]
}

// MarshalText makes levels readable in JSON.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// Short is the one-letter tag used in rendered output ("" for unknown).
func (l Level) Short() string {
	if l <= LevelUnknown || int(l) >= len(levelNames) {
		return ""
	}
	return "TDINWEC"[l-1 : l]
}

// AtLeast reports whether l passes a minimum-level filter. Lines without a
// detectable level count as info, so they survive "info" but not "warn".
func (l Level) AtLeast(min Level) bool {
	if l == LevelUnknown {
		l = LevelInfo
	}
	return l >= min
}

// JournalPriority is the journalctl -p argument that selects l and above.
func (l Level) JournalPriority() (string, bool) {
	switch l {
	case LevelCrit:
		return "crit", true
	case LevelError:
		return "err", true
	case LevelWarn:
		return "warning", true
	case LevelNotice:
		return "notice", true
	case LevelInfo:
		return "info", true
	case LevelDebug, LevelTrace:
		return "debug", true
	}
	return "", false
}

// ParseLevel understands level names (any case) and syslog numbers 0-7.
func ParseLevel(s string) (Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "trace", "verbose", "finest", "finer":
		return LevelTrace, true
	case "debug", "dbg", "fine", "7":
		return LevelDebug, true
	case "info", "information", "informational", "6":
		return LevelInfo, true
	case "notice", "5":
		return LevelNotice, true
	case "warn", "warning", "4":
		return LevelWarn, true
	case "err", "error", "severe", "3":
		return LevelError, true
	case "crit", "critical", "fatal", "panic", "alert", "emerg", "emergency", "0", "1", "2":
		return LevelCrit, true
	}
	return LevelUnknown, false
}

// fromSyslog maps a syslog priority (0-7) to a Level.
func fromSyslog(n int) Level {
	switch {
	case n < 0 || n > 7:
		return LevelUnknown
	case n <= 2:
		return LevelCrit
	case n == 3:
		return LevelError
	case n == 4:
		return LevelWarn
	case n == 5:
		return LevelNotice
	case n == 6:
		return LevelInfo
	}
	return LevelDebug
}

// fromPino maps the numeric scale of pino/bunyan (10 trace ... 60 fatal).
func fromPino(n float64) Level {
	switch {
	case n >= 60:
		return LevelCrit
	case n >= 50:
		return LevelError
	case n >= 40:
		return LevelWarn
	case n >= 30:
		return LevelInfo
	case n >= 20:
		return LevelDebug
	case n >= 10:
		return LevelTrace
	}
	return LevelUnknown
}

const lvlWords = `FATAL|CRITICAL|CRIT|PANIC|EMERGENCY|EMERG|ALERT|SEVERE|ERROR|ERR|WARNING|WARN|NOTICE|INFORMATION|INFO|DEBUG|DBG|TRACE|VERBOSE`

var (
	reLvlBracket = regexp.MustCompile(`^\s*[\[(<]\s*(?i:(` + lvlWords + `))\s*[\])>]\s*[:|-]?\s*`)
	reLvlColon   = regexp.MustCompile(`^\s*(?i:(` + lvlWords + `))\s*:\s*`)
	reLvlUpper   = regexp.MustCompile(`^\s*(` + lvlWords + `)(?:\s*[|:-]\s*|\s+|$)`)
	reLvlKV      = regexp.MustCompile(`(?i)\b(?:level|lvl|severity|loglevel|levelname)=["']?([A-Za-z]+)`)
	reLvlAny     = regexp.MustCompile(`\b(FATAL|CRITICAL|PANIC|ERROR|SEVERE|WARNING|WARN|INFO|DEBUG)\b`)
	reGlog       = regexp.MustCompile(`^([IWEF])\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?\s+(?:\d+\s+)?`)
	reTraceback  = regexp.MustCompile(`^(?:Traceback \(most recent call last\)|Exception in thread |Caused by: |panic: |fatal error: )`)
	reKernelBad  = regexp.MustCompile(`Out of memory|oom-kill|Killed process|segfault at|I/O error|Call Trace:|\bBUG: |Failed to start |Failed with result|kernel panic`)
)

var bracketLetter = map[string]Level{"T": LevelTrace, "D": LevelDebug, "I": LevelInfo, "N": LevelNotice, "W": LevelWarn, "E": LevelError, "F": LevelCrit, "C": LevelCrit}

var reLvlLetter = regexp.MustCompile(`^\s*[\[(]([TDINWEFC])[\])]\s*[:|-]?\s*`)

// leadLevel recognizes a level token at the start of msg (after the
// timestamp/host prefix was removed) and returns the message without it.
func leadLevel(msg string) (Level, string, bool) {
	for _, re := range []*regexp.Regexp{reLvlBracket, reLvlColon, reLvlUpper} {
		if m := re.FindStringSubmatchIndex(msg); m != nil {
			if l, ok := ParseLevel(msg[m[2]:m[3]]); ok {
				return l, msg[m[1]:], true
			}
		}
	}
	if m := reLvlLetter.FindStringSubmatchIndex(msg); m != nil {
		return bracketLetter[msg[m[2]:m[3]]], msg[m[1]:], true
	}
	if m := reGlog.FindStringSubmatchIndex(msg); m != nil {
		l := map[string]Level{"I": LevelInfo, "W": LevelWarn, "E": LevelError, "F": LevelCrit}[msg[m[2]:m[3]]]
		return l, msg[m[1]:], true
	}
	return LevelUnknown, msg, false
}

// bodyLevel looks for a level anywhere near the start of msg: key=value
// forms, level words and well-known failure phrases.
func bodyLevel(msg string) Level {
	head := msg
	if len(head) > 200 {
		head = head[:200]
	}
	if m := reLvlKV.FindStringSubmatch(head); m != nil {
		if l, ok := ParseLevel(m[1]); ok {
			return l
		}
	}
	if m := reLvlAny.FindString(head); m != "" {
		if l, ok := ParseLevel(m); ok {
			return l
		}
	}
	switch {
	case strings.HasPrefix(msg, "panic:") || strings.HasPrefix(msg, "fatal error:"):
		return LevelCrit
	case reTraceback.MatchString(msg), reKernelBad.MatchString(head):
		return LevelError
	}
	return LevelUnknown
}
