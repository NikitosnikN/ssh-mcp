package logpat

import (
	"regexp"
	"strings"
)

var (
	reJournalISO = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?[+-]\d{2}:?\d{2})\s+`)
	reISOTS      = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)(?:\s+|$)`)
	reDockerTS   = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)(?: |$)`)
	reSlashTS    = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+`)
	reSyslogTS   = regexp.MustCompile(`^([A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2})\s+`)
	reBrackTS    = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\]]*)\]\s*`)
	reTimeTS     = regexp.MustCompile(`^(\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)\s+`)
	reKVTime     = regexp.MustCompile(`^(?:time|ts|timestamp)=("[^"]*"|\S+)\s+`)
	reKernelTS   = regexp.MustCompile(`^\[\s*\d+\.\d+\]\s*`)
	reHostIdent  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]* ([A-Za-z0-9_.@/-]+)(?:\[(\d+)\])?: ?`)
	reIdent      = regexp.MustCompile(`^([A-Za-z0-9_.@/-]+)(?:\[\d+\])?:(?: |$)`)
	reIdentPID   = regexp.MustCompile(`^([A-Za-z0-9_.@/-]+)\[\d+\]:(?: |$)`)
	reNginxErr   = regexp.MustCompile(`^\d+#\d+: (?:\*\d+ )?`)
	reSyslogPri  = regexp.MustCompile(`^<(\d{1,3})>`)
	reLvlThread  = regexp.MustCompile(`^\[[^\]\n]{1,40}\]\s+`)

	reDate      = regexp.MustCompile(`(\d{4})[-/](\d{2})[-/](\d{2})`)
	reClock     = regexp.MustCompile(`(\d{2}:\d{2}):\d{2}`)
	reSyslogDay = regexp.MustCompile(`^([A-Z][a-z]{2}) {1,2}(\d{1,2}) `)

	reAccess = regexp.MustCompile(`^(\S+) \S+ \S+ \[(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}:\d{2}):\d{2} [^\]]*\] "(\S+) ([^"]*?)(?: HTTP/[\d.]+)?" (\d{3}) (\S+)`)
)

var months = map[string]string{
	"Jan": "01", "Feb": "02", "Mar": "03", "Apr": "04", "May": "05", "Jun": "06",
	"Jul": "07", "Aug": "08", "Sep": "09", "Oct": "10", "Nov": "11", "Dec": "12",
}

// setStamp records a timestamp unless a primary one is already set.
func setStamp(r *Record, ts string) {
	if r.TS != "" {
		return
	}
	r.TS = ts
	if m := reDate.FindStringSubmatch(ts); m != nil {
		r.Date = m[2] + "-" + m[3]
	} else if m := reSyslogDay.FindStringSubmatch(ts); m != nil {
		if mm, ok := months[m[1]]; ok {
			r.Date = mm + "-" + pad2(m[2])
		}
	}
	if m := reClock.FindStringSubmatch(ts); m != nil {
		r.Clock = m[1]
	}
}

func pad2(s string) string {
	if len(s) == 1 {
		return "0" + s
	}
	return s
}

// parseLine splits one (redacted) raw line into prefix fields and message.
func parseLine(line string, o Options) Record {
	r := Record{Raw: line, Lines: 1}
	rest := line
	if o.Docker {
		// Exactly one space follows the stamp; more is indentation.
		if m := reDockerTS.FindStringSubmatchIndex(rest); m != nil {
			setStamp(&r, rest[m[2]:m[3]])
			rest = rest[m[1]:]
		}
	}
	r.body = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "{") && parseJSON(&r, rest) {
		return r
	}
	if parseAccess(&r, rest) {
		return r
	}
	msg := stripPrefix(&r, rest)
	r.indented = msg != "" && (msg[0] == ' ' || msg[0] == '\t')
	if !r.indented {
		if l, m2, ok := leadLevel(msg); ok {
			r.Level, msg = l, m2
		} else if m := reLvlThread.FindString(msg); m != "" {
			if l, m2, ok := leadLevel(msg[len(m):]); ok {
				r.Level, msg = l, m2
			}
		}
		msg = postIdent(&r, msg)
		if r.Level == LevelUnknown {
			if l, m2, ok := leadLevel(msg); ok {
				r.Level, msg = l, m2
			}
		}
	}
	msg = reKernelTS.ReplaceAllString(msg, "")
	r.Msg = strings.TrimSpace(msg)
	if r.Level == LevelUnknown && !r.indented {
		r.Level = bodyLevel(r.Msg)
	}
	r.Masked = collapse(Mask(r.Msg))
	if strings.HasPrefix(r.Msg, "Traceback (most recent") {
		r.tb = true
		r.Level = max(r.Level, LevelError)
	}
	return r
}

// stripPrefix removes priority, timestamp and syslog host/program prefixes
// from rest, filling Date/Clock/Source/Level/stamped, and returns the message.
func stripPrefix(r *Record, rest string) string {
	if m := reSyslogPri.FindStringSubmatchIndex(rest); m != nil {
		if n := atoi(rest[m[2]:m[3]]); n < 192 {
			r.Level = fromSyslog(n & 7)
			rest = rest[m[1]:]
		}
	}
	if m := reKernelTS.FindString(rest); m != "" {
		return rest[len(m):]
	}
	journalish := false
	for _, re := range []*stampRe{
		{reBrackTS, false}, {reSyslogTS, true}, {reJournalISO, true},
		{reSlashTS, false}, {reISOTS, false}, {reTimeTS, false}, {reKVTime, false},
	} {
		m := re.re.FindStringSubmatchIndex(rest)
		if m == nil {
			continue
		}
		ts := strings.Trim(rest[m[2]:m[3]], `"`)
		setStamp(r, ts)
		r.stamped = true
		journalish = re.journal || (re.re == reISOTS && isOffsetISO(ts))
		rest = rest[m[1]:]
		break
	}
	if journalish {
		if _, _, ok := leadLevel(rest); !ok {
			if m := reHostIdent.FindStringSubmatchIndex(rest); m != nil {
				r.Source = rest[m[2]:m[3]]
				return rest[m[1]:]
			}
		}
	}
	return rest
}

type stampRe struct {
	re      *regexp.Regexp
	journal bool
}

// isOffsetISO reports an RFC 3339 stamp with a numeric zone offset, the form
// rsyslog and journalctl short-iso use before `host program[pid]:`.
func isOffsetISO(ts string) bool {
	if !strings.Contains(ts, "T") || len(ts) < 6 {
		return false
	}
	t := ts[len(ts)-6:]
	return (t[0] == '+' || t[0] == '-') && t[3] == ':' || (ts[len(ts)-5] == '+' || ts[len(ts)-5] == '-')
}

// postIdent strips `nginx pid#tid:` and `program[pid]:` / `logger.name:`
// tokens. A bare lowercase word before a colon stays part of the message.
func postIdent(r *Record, msg string) string {
	if m := reNginxErr.FindStringIndex(msg); m != nil {
		if r.Source == "" {
			r.Source = "nginx"
		}
		return msg[m[1]:]
	}
	if r.Source != "" {
		return msg
	}
	if m := reIdentPID.FindStringSubmatchIndex(msg); m != nil && isProgName(msg[m[2]:m[3]]) {
		r.Source = msg[m[2]:m[3]]
		return msg[m[1]:]
	}
	if m := reIdent.FindStringSubmatchIndex(msg); m != nil {
		if name := msg[m[2]:m[3]]; strings.ContainsAny(name, "./-@") && isProgName(name) && !upperLeaf(name) {
			r.Source = name
			return msg[m[1]:]
		}
	}
	return msg
}

// isProgName accepts lowercase-ish names (sshd, systemd-logind, app.worker)
// and rejects exception names and sentences.
func isProgName(s string) bool {
	if s == "" || len(s) > 48 {
		return false
	}
	c := s[0]
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

// upperLeaf reports names like java.lang.IllegalStateException: class names
// are exceptions, not programs.
func upperLeaf(name string) bool {
	leaf := name
	if i := strings.LastIndexAny(name, "./"); i >= 0 {
		leaf = name[i+1:]
	}
	return leaf != "" && leaf[0] >= 'A' && leaf[0] <= 'Z'
}

func atoi(s string) int {
	n := 0
	for i := 0; i < len(s) && i < 6; i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// parseAccess recognizes combined/common access log lines. The template keeps
// method, path (without query) and status; client, size, referer and agent
// vary and are left out.
func parseAccess(r *Record, s string) bool {
	m := reAccess.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	r.Source = "access"
	r.stamped = true
	setStamp(r, m[4]+"-"+months[m[3]]+"-"+m[2]+" "+m[5]+":00")
	path, status := m[7], m[8]
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	r.Msg = m[1] + " " + m[6] + " " + path + " " + status
	// Only failing paths are worth a template of their own; for the rest the
	// path is noise, and a lone example line still shows a real one.
	shown := "<path>"
	switch status[0] {
	case '5':
		r.Level, shown = LevelError, collapse(Mask(path))
	case '4':
		r.Level = LevelWarn
	default:
		r.Level = LevelInfo
	}
	r.Masked = m[6] + " " + shown + " " + status
	return true
}
