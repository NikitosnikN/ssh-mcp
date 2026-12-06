package output

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Defaults for Query.
const (
	DefaultQueryLines = 200
	DefaultQueryBytes = 24 << 10
	// maxQueryLines bounds the formatted lines collected before shaping, so a
	// grep that matches every line of a 200 MB file stays cheap.
	maxQueryLines = 50000
	// maxJQBytes is the largest stream jq will load into memory.
	maxJQBytes = 64 << 20
)

// Query implements the `output` tool: it answers req from the stored output
// o. maxLines bounds the result (<= 0 means DefaultQueryLines).
//
// Without lines/grep/jq the shaped stream is returned. lines selects a range
// ("200-260", "-50" = last 50, "100-" = from 100 to the end, "7" = one line);
// grep filters lines with a Go regexp, printing `N:text` for matches and
// `N-text` for context lines with `--` between non-adjacent groups; grep may be
// combined with lines. jq runs over stdout parsed as JSON or JSON Lines and
// prints one result per line (strings raw, like jq -r). stream selects
// stdout (default), stderr or both. All results are redacted and truncated
// head+tail like normal command output.
func Query(o *Output, req core.OutputRequest, maxLines int) (string, error) {
	return QueryOpts(o, req, ShapeOpts{MaxLines: maxLines})
}

// QueryOpts is Query with explicit shaping limits (MaxLines, MaxBytes). Zero
// limits get DefaultQueryLines / DefaultQueryBytes; redaction is always on.
func QueryOpts(o *Output, req core.OutputRequest, so ShapeOpts) (string, error) {
	if so.MaxLines <= 0 {
		so.MaxLines = DefaultQueryLines
	}
	if so.MaxBytes <= 0 {
		so.MaxBytes = DefaultQueryBytes
	}
	so.OutID = o.ID
	so.Redact = true

	var streams []string
	switch req.Stream {
	case "", StreamStdout:
		streams = []string{StreamStdout}
	case StreamStderr:
		streams = []string{StreamStderr}
	case StreamBoth:
		streams = []string{StreamStdout, StreamStderr}
	default:
		return "", core.Errf(core.ErrBadRequest, "unknown stream %q (use stdout, stderr or both)", req.Stream)
	}
	if req.Context < 0 {
		return "", core.Errf(core.ErrBadRequest, "context must be >= 0")
	}
	if req.JQ != "" {
		if req.Grep != "" || req.Lines != "" {
			return "", core.Errf(core.ErrBadRequest, "jq cannot be combined with grep or lines")
		}
		if len(streams) != 1 {
			return "", core.Errf(core.ErrBadRequest, "jq works on a single stream, not both")
		}
		return queryJQ(o, streams[0], req.JQ, so)
	}

	var re *regexp.Regexp
	if req.Grep != "" {
		var err error
		if re, err = regexp.Compile(req.Grep); err != nil {
			return "", core.Errf(core.ErrBadRequest, "grep: %v", err)
		}
	}
	rng, err := parseRange(req.Lines)
	if err != nil {
		return "", err
	}

	if re == nil && rng == nil {
		// Plain read: full shaping rules.
		so.Dedupe, so.CollapseTables = true, true
		return joinStreams(o, streams, func(st string) (string, error) {
			sh, err := o.ShapeStream(st, so)
			return sh.Text, err
		})
	}

	return joinStreams(o, streams, func(st string) (string, error) {
		lines, matched, err := selectLines(o, st, rng, re, req.Context)
		if err != nil {
			return "", err
		}
		if len(lines) == 0 {
			if re != nil {
				return "no matches", nil
			}
			return fmt.Sprintf("no lines in range (%s has %d lines)", st, o.streamLines(st)), nil
		}
		// Redact over the joined text so multi-line secrets (PEM) are caught.
		lines = strings.Split(Redact(strings.Join(lines, "\n")), "\n")
		sh := finishShape(lines, -1, 0, 0, so)
		txt := sh.Text
		if matched > 0 && len(lines) >= maxQueryLines {
			txt += fmt.Sprintf("\n… output capped at %d lines (%d matches total)", maxQueryLines, matched)
		}
		return txt, nil
	})
}

func (o *Output) streamLines(st string) int {
	if st == StreamStderr {
		return o.StderrLines
	}
	return o.StdoutLines
}

// joinStreams runs f per stream. With several non-empty results each one gets
// a "stdout:"/"stderr:" label.
func joinStreams(o *Output, streams []string, f func(string) (string, error)) (string, error) {
	if len(streams) == 1 {
		return f(streams[0])
	}
	var parts []string
	for _, st := range streams {
		if o.streamLines(st) == 0 {
			continue
		}
		txt, err := f(st)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(txt) == "" || txt == "no matches" {
			continue
		}
		parts = append(parts, st+":\n"+txt)
	}
	if len(parts) == 0 {
		return "no matches", nil
	}
	return strings.Join(parts, "\n"), nil
}

func queryJQ(o *Output, stream, expr string, so ShapeOpts) (string, error) {
	size := o.StdoutBytes
	if stream == StreamStderr {
		size = o.StderrBytes
	}
	if size > maxJQBytes {
		return "", core.Errf(core.ErrBadRequest, "jq: %s is %d bytes, too large for jq (limit %d); use grep or lines", stream, size, maxJQBytes)
	}
	data, err := o.Read(stream)
	if err != nil {
		return "", err
	}
	vals, err := RunJQ(data, expr)
	if err != nil {
		return "", err
	}
	txt, err := FormatJQ(vals)
	if err != nil {
		return "", err
	}
	if txt == "" {
		return "no results", nil
	}
	return Shape([]byte(txt), so).Text, nil
}

// lineRange is a resolved "lines" selector. from/to are 1-based inclusive;
// to == 0 means "to the end"; last > 0 means "the last N lines".
type lineRange struct {
	from, to int
	last     int
}

func parseRange(s string) (*lineRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	bad := func() (*lineRange, error) {
		return nil, core.Errf(core.ErrBadRequest, "lines: invalid range %q (use 200-260, -50, 100- or 7)", s)
	}
	num := func(t string) (int, bool) {
		n, err := strconv.Atoi(strings.TrimSpace(t))
		return n, err == nil && n > 0
	}
	if strings.HasPrefix(s, "-") {
		n, ok := num(s[1:])
		if !ok {
			return bad()
		}
		return &lineRange{last: n}, nil
	}
	a, b, isRange := strings.Cut(s, "-")
	from, ok := num(a)
	if !ok {
		return bad()
	}
	if !isRange {
		return &lineRange{from: from, to: from}, nil
	}
	if strings.TrimSpace(b) == "" {
		return &lineRange{from: from}, nil
	}
	to, ok := num(b)
	if !ok || to < from {
		return bad()
	}
	return &lineRange{from: from, to: to}, nil
}

// selectLines scans one stream and returns formatted lines for the range
// and/or grep. matched is the number of grep matches seen.
func selectLines(o *Output, stream string, rng *lineRange, re *regexp.Regexp, ctx int) ([]string, int, error) {
	from, to := 1, 0
	if rng != nil {
		if rng.last > 0 {
			from = max(1, o.streamLines(stream)-rng.last+1)
		} else {
			from, to = rng.from, rng.to
		}
	}
	r, err := o.Open(stream)
	if err != nil {
		return nil, 0, err
	}
	defer r.Close()

	type numbered struct {
		n int
		s string
	}
	var (
		out       []string
		matched   int
		ring      []numbered // pending before-context
		lastShown int
		after     int
	)
	emit := func(n int, sep byte, s string) {
		if len(out) < maxQueryLines {
			if re != nil {
				out = append(out, strconv.Itoa(n)+string(sep)+s)
			} else {
				out = append(out, s)
			}
		}
		lastShown = n
	}
	err = eachLine(r, func(n int, raw string) bool {
		if n < from {
			return true
		}
		if to > 0 && n > to {
			return false
		}
		line := cleanLine(StripControl(raw))
		if re == nil {
			emit(n, ':', line)
			return len(out) < maxQueryLines
		}
		if re.MatchString(line) {
			matched++
			if len(out) >= maxQueryLines {
				return true // keep counting only
			}
			first := n
			if len(ring) > 0 {
				first = ring[0].n
			}
			if len(out) > 0 && ctx > 0 && first > lastShown+1 {
				out = append(out, "--")
			}
			for _, c := range ring {
				emit(c.n, '-', c.s)
			}
			ring = ring[:0]
			emit(n, ':', line)
			after = ctx
			return true
		}
		if after > 0 {
			emit(n, '-', line)
			after--
			return true
		}
		if ctx > 0 {
			if len(ring) == ctx {
				copy(ring, ring[1:])
				ring = ring[:ctx-1]
			}
			ring = append(ring, numbered{n, line})
		}
		return true
	})
	return out, matched, err
}
