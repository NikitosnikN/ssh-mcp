package logpat

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// parseJSON recognizes `journalctl -o json` entries and structured app logs
// (level/lvl/severity + msg/message fields). It returns false for anything
// else so the line is parsed as plain text.
func parseJSON(r *Record, s string) bool {
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return false
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			raw, ok := m[k]
			if !ok {
				continue
			}
			var v string
			if json.Unmarshal(raw, &v) == nil {
				return v
			}
		}
		return ""
	}
	msg := str("MESSAGE", "msg", "message", "event", "log")
	_, journal := m["__CURSOR"]
	if !journal {
		_, journal = m["_SYSTEMD_UNIT"]
	}
	if msg == "" && !journal {
		return false
	}
	if journal {
		r.Cursor = str("__CURSOR")
		r.Source = str("SYSLOG_IDENTIFIER", "_COMM")
		if p, err := strconv.Atoi(str("PRIORITY")); err == nil {
			r.Level = fromSyslog(p)
		}
		if us, err := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64); err == nil {
			t := time.UnixMicro(us).UTC()
			r.TS = t.Format("2006-01-02T15:04:05Z")
			r.Date, r.Clock = t.Format("01-02"), t.Format("15:04")
		}
		r.stamped = true
		if msg == "" {
			msg = "(binary message)"
		}
	} else {
		r.structured = true
		r.stamped = true
		r.Source = str("logger", "name", "component", "caller", "module")
		if ts := str("time", "ts", "timestamp", "@timestamp", "t"); ts != "" {
			setStamp(r, ts)
		}
		r.Level = jsonLevel(m)
		if e := str("error", "err", "exception"); e != "" {
			msg += ": " + e
		}
	}
	// Multi-line messages: the first line is the message, the rest are
	// continuation lines of the same record.
	first, more, _ := strings.Cut(strings.TrimSpace(msg), "\n")
	r.Msg = strings.TrimSpace(first)
	for _, l := range strings.Split(more, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			r.Lines++
			if len(r.Cont) < 60 {
				r.Cont = append(r.Cont, l)
			}
		}
	}
	if journal {
		// Readable stand-in for the JSON blob: examples and stored output
		// show this instead.
		r.Raw = strings.TrimSpace(r.TS + " " + prefixed(r.Source, r.Msg))
	}
	if !journal && r.Level == LevelUnknown {
		r.Level = bodyLevel(r.Msg)
	}
	r.Masked = collapse(Mask(r.Msg))
	return true
}

func prefixed(source, msg string) string {
	if source == "" {
		return msg
	}
	return source + ": " + msg
}

// jsonLevel reads the level of a structured log from the usual field names.
func jsonLevel(m map[string]json.RawMessage) Level {
	for _, k := range []string{"level", "lvl", "severity", "levelname", "log.level", "loglevel"} {
		raw, ok := m[k]
		if !ok {
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			if l, ok := ParseLevel(s); ok {
				return l
			}
			continue
		}
		var f float64
		if json.Unmarshal(raw, &f) == nil {
			if f >= 10 {
				return fromPino(f)
			}
			return fromSyslog(int(f))
		}
	}
	return LevelUnknown
}
