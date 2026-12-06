package logpat

import (
	"regexp"
	"strings"
)

// Record is one logical log entry: a first line plus its continuation lines
// (stack traces, indented details).
type Record struct {
	Date   string   `json:"date,omitempty"`   // "MM-DD" when the source line carries a date
	Clock  string   `json:"clock,omitempty"`  // "HH:MM"
	TS     string   `json:"ts,omitempty"`     // primary timestamp as printed
	Level  Level    `json:"level"`            // LevelUnknown when none was found
	Source string   `json:"source,omitempty"` // program / logger name
	Msg    string   `json:"msg"`              // first-line message, prefix removed
	Cont   []string `json:"cont,omitempty"`   // kept continuation lines (trimmed)
	Lines  int      `json:"lines"`            // raw lines, continuations included
	Cursor string   `json:"cursor,omitempty"` // journal cursor of the entry

	Raw    string `json:"-"` // first raw line (already redacted)
	body   string // line without the docker timestamp, trimmed
	Masked string `json:"-"` // Msg with variable tokens masked
	key    string // last "exception-like" continuation line

	stamped    bool // the line carried its own timestamp (docker's does not count)
	indented   bool // the message starts with whitespace
	structured bool // JSON line
	tb         bool // inside a traceback
}

// Options configures parsing.
type Options struct {
	// Docker: every line starts with a `docker logs --timestamps` stamp.
	Docker bool
	// Redact is applied to every raw line before anything is derived from it,
	// so secrets can neither reach templates nor examples. May be nil.
	Redact func(string) string
	// MaxCont limits the continuation lines kept per record (default 60);
	// extra lines are still counted in Lines.
	MaxCont int
}

func (o Options) maxCont() int {
	if o.MaxCont > 0 {
		return o.MaxCont
	}
	return 60
}

// Parser assembles records from raw lines.
type Parser struct {
	o    Options
	recs []Record
}

// NewParser returns a parser for the given options.
func NewParser(o Options) *Parser { return &Parser{o: o} }

// Records returns the records parsed so far.
func (p *Parser) Records() []Record { return p.recs }

// ParseLines parses all lines at once.
func ParseLines(lines []string, o Options) []Record {
	p := NewParser(o)
	for _, l := range lines {
		p.Feed(l)
	}
	return p.Records()
}

var (
	reTraceStart = regexp.MustCompile(`^(?:Traceback \(most recent call last\)|Caused by:|Suppressed:|goroutine \d+ \[|\.\.\. \d+ (?:more|common frames omitted)|During handling of the above|The above exception was)`)
	reCause      = regexp.MustCompile(`^(?:Caused by:|Suppressed:)`)
	reExcLine    = regexp.MustCompile(`^[A-Za-z_][\w.$]*(?:Error|Exception|Exit|Interrupt|Warning|Failure|Panic)(?::|$)`)
	reSkip       = regexp.MustCompile(`^-- (?:Logs begin|Journal begins|No entries|Boot |Reboot|cursor:)`)
	reANSI       = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b.`)
)

// Feed adds one raw line. Blank lines and journalctl banners are ignored.
func (p *Parser) Feed(line string) {
	line = clean(line)
	if strings.TrimSpace(line) == "" || reSkip.MatchString(line) {
		return
	}
	if p.o.Redact != nil {
		line = p.o.Redact(line)
	}
	cur := parseLine(line, p.o)
	if n := len(p.recs); n > 0 && isCont(&p.recs[n-1], &cur) {
		p.attach(&p.recs[n-1], &cur)
		return
	}
	p.recs = append(p.recs, cur)
}

// attach folds cur into the record it continues.
func (p *Parser) attach(last, cur *Record) {
	last.Lines++
	text := cur.body
	if len(last.Cont) < p.o.maxCont() {
		last.Cont = append(last.Cont, text)
	}
	if reTraceStart.MatchString(text) {
		last.tb = true
		if last.Level < LevelError {
			last.Level = LevelError
		}
	}
	if reCause.MatchString(text) || (last.tb && reExcLine.MatchString(text)) {
		last.key = text
	}
}

// isCont decides whether cur continues prev.
func isCont(prev, cur *Record) bool {
	if cur.indented {
		return true
	}
	m := cur.body
	if reTraceStart.MatchString(m) {
		if strings.HasPrefix(m, "Traceback") {
			return prev.stamped || prev.Level >= LevelWarn
		}
		return true
	}
	if prev.tb && !cur.stamped && reExcLine.MatchString(m) {
		return true
	}
	// An unstamped line inside a stamped stream belongs to the record above.
	return prev.stamped && !prev.structured && !cur.stamped && !cur.structured &&
		cur.Level == LevelUnknown && cur.Source == "" && !strings.HasPrefix(cur.body, "{")
}

// Text returns the record as printable lines: the first line followed by the
// kept continuation lines, indented.
func (r *Record) Text() string {
	if len(r.Cont) == 0 {
		return r.Raw
	}
	return r.Raw + "\n  " + strings.Join(r.Cont, "\n  ")
}

// Sig is the grouping signature: the masked first line, plus the masked key
// continuation (the exception line of a traceback) when there is one, so that
// tracebacks of the same failure group together even when frames differ.
func (r *Record) Sig() string {
	if r.key == "" {
		return r.Masked
	}
	return r.Masked + " ⏎ " + collapse(Mask(r.key))
}

// Key returns the key continuation line ("" when none).
func (r *Record) Key() string { return r.key }

// clean strips ANSI escapes and control characters (except tab).
func clean(s string) string {
	if !strings.ContainsAny(s, "\x1b\r\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x1e\x1f\x7f") {
		return strings.TrimRight(s, "\n")
	}
	s = reANSI.ReplaceAllString(s, "")
	if i := strings.LastIndexByte(s, '\r'); i >= 0 && i < len(s)-1 {
		s = s[i+1:] // progress output: keep the final state
	}
	return strings.Map(func(r rune) rune {
		if r == '\t' || (r >= 0x20 && r != 0x7f) {
			return r
		}
		return -1
	}, strings.TrimRight(s, "\n"))
}
