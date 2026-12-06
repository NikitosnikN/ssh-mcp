package engine

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/logpat"
)

// logStore remembers since_last cursors per session and source. The zero
// value is ready to use.
type logStore struct {
	mu   sync.Mutex
	curs map[string]*logCursor // session id + "\x00" + plan key
}

func (s *logStore) get(sid string, p *logPlan) *logCursor {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.curs[sid+"\x00"+p.key()]; c != nil {
		cp := *c
		return &cp
	}
	return nil
}

func (s *logStore) set(sid string, p *logPlan, c logCursor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.curs == nil {
		s.curs = map[string]*logCursor{}
	}
	s.curs[sid+"\x00"+p.key()] = &c
}

// drop forgets the cursors of a closed session.
func (s *logStore) drop(sid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.curs {
		if strings.HasPrefix(k, sid+"\x00") {
			delete(s.curs, k)
		}
	}
}

// maxLogBytes bounds the stdout kept in memory for one logs call.
const maxLogBytes = 32 << 20

// capBuf keeps at most max bytes and counts the rest.
type capBuf struct {
	b       []byte
	max     int
	dropped int
}

func (c *capBuf) Write(p []byte) (int, error) {
	room := c.max - len(c.b)
	switch {
	case room <= 0:
		c.dropped += len(p)
	case len(p) > room:
		c.b = append(c.b, p[:room]...)
		c.dropped += len(p) - room
	default:
		c.b = append(c.b, p...)
	}
	return len(p), nil
}

// fileStat is the parsed "\x1eSTAT id size" line of a file read.
type fileStat struct {
	id   string
	size int64
	ok   bool
}

// splitFileOutput removes the STAT line from file output.
func splitFileOutput(out string) (fileStat, string) {
	rest, ok := strings.CutPrefix(out, fileStatPrefix)
	if !ok {
		return fileStat{}, out
	}
	line, body, _ := strings.Cut(rest, "\n")
	f := strings.Fields(line)
	if len(f) != 2 {
		return fileStat{}, body
	}
	n, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return fileStat{}, body
	}
	return fileStat{id: f[0], size: n, ok: true}, body
}

// journalCursor extracts the "-- cursor: X" trailer of journalctl
// --show-cursor and returns the output without it.
func journalCursor(out string) (cursor, rest string) {
	i := strings.LastIndex(out, "-- cursor: ")
	if i < 0 || (i > 0 && out[i-1] != '\n') {
		return "", out
	}
	line, tail, _ := strings.Cut(out[i:], "\n")
	return strings.TrimSpace(strings.TrimPrefix(line, "-- cursor: ")), out[:i] + tail
}

// dockerStamp returns the RFC 3339 stamp that starts a `docker logs
// --timestamps` line.
func dockerStamp(line string) (string, time.Time, bool) {
	tok, _, _ := strings.Cut(line, " ")
	if len(tok) < 20 || tok[4] != '-' || tok[10] != 'T' {
		return "", time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, tok)
	if err != nil {
		return "", time.Time{}, false
	}
	return tok, t, true
}

// dropSeenDocker removes lines at or before the cursor stamp (docker's
// --since is inclusive) and returns the stamp of the last line kept or seen.
func dropSeenDocker(lines []string, since string) (kept []string, last string) {
	var cut time.Time
	if since != "" {
		if t, err := time.Parse(time.RFC3339Nano, since); err == nil {
			cut = t
		}
	}
	last = since
	for _, l := range lines {
		stamp, t, ok := dockerStamp(l)
		if ok && !cut.IsZero() && !t.After(cut) {
			continue
		}
		if ok {
			last = stamp
		}
		kept = append(kept, l)
	}
	return kept, last
}

// readableJournal turns parsed journal records into text lines for the output
// store; the cursor of the last entry is returned.
func readableJournal(recs []logpat.Record) (text, cursor string) {
	var sb strings.Builder
	for i := range recs {
		sb.WriteString(recs[i].Text())
		sb.WriteByte('\n')
		if recs[i].Cursor != "" {
			cursor = recs[i].Cursor
		}
	}
	return sb.String(), cursor
}

// nonEmptyLines counts non-blank lines.
func nonEmptyLines(s string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	return n
}
