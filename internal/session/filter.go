package session

import (
	"bytes"
	"io"
	"strconv"
	"sync"
)

// maxTrailer bounds how much is held back while waiting for the closing
// marker; anything longer is not a trailer.
const maxTrailer = 8 << 10

// TrailerFilter wraps the stderr writer of a wrapped command: it removes the
// cwd trailer and the pid marker (even when split across Write calls) and
// remembers what they carried. Call Close after the command ended.
type TrailerFilter struct {
	dst io.Writer

	mu    sync.Mutex
	pend  []byte
	cwd   string
	seen  bool
	pid   int
	pidOK bool
}

// NewTrailerFilter returns a filter that forwards everything but the trailer
// to dst.
func NewTrailerFilter(dst io.Writer) *TrailerFilter { return &TrailerFilter{dst: dst} }

// Cwd returns the directory reported by the last trailer.
func (f *TrailerFilter) Cwd() (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cwd, f.seen
}

// Pid returns the process id announced by the wrapper's pid marker (the
// shell that runs the command), once it has been seen.
func (f *TrailerFilter) Pid() (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pid, f.pidOK
}

// markers are the framed sequences removed from stderr; the index is the
// kind passed to accept.
var markers = [...]string{trailerPrefix, pidPrefix}

// classifyMarker reports which marker rest starts with (-1 if none) and, if
// none, whether rest is a proper prefix of one (so more bytes are needed).
func classifyMarker(rest []byte) (kind int, partial bool) {
	for k, m := range markers {
		if bytes.HasPrefix(rest, []byte(m)) {
			return k, false
		}
		if len(rest) < len(m) && bytes.HasPrefix([]byte(m), rest) {
			partial = true
		}
	}
	return -1, partial
}

func (f *TrailerFilter) accept(kind int, v string) {
	switch kind {
	case 0:
		f.cwd, f.seen = v, true
	case 1:
		if n, err := strconv.Atoi(v); err == nil && n > 1 && !f.pidOK {
			f.pid, f.pidOK = n, true
		}
	}
}

func (f *TrailerFilter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data := p
	if len(f.pend) > 0 {
		data = append(f.pend, p...)
		f.pend = nil
	}
	for len(data) > 0 {
		i := bytes.IndexByte(data, trailerEnd)
		if i < 0 {
			return len(p), f.forward(data)
		}
		if i > 0 {
			if err := f.forward(data[:i]); err != nil {
				return len(p), err
			}
		}
		rest := data[i:]
		kind, partial := classifyMarker(rest)
		switch {
		case kind >= 0:
			j := bytes.IndexByte(rest[1:], trailerEnd)
			if j < 0 {
				if len(rest) > maxTrailer {
					if err := f.forward(rest[:1]); err != nil {
						return len(p), err
					}
					data = rest[1:]
					continue
				}
				f.pend = append([]byte(nil), rest...)
				return len(p), nil
			}
			f.accept(kind, string(rest[len(markers[kind]):j+1]))
			data = rest[j+2:]
		case partial:
			f.pend = append([]byte(nil), rest...)
			return len(p), nil
		default:
			if err := f.forward(rest[:1]); err != nil {
				return len(p), err
			}
			data = rest[1:]
		}
	}
	return len(p), nil
}

// Close flushes held-back bytes unless they are the beginning of a trailer
// (which is dropped, never leaked).
func (f *TrailerFilter) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	pend := f.pend
	f.pend = nil
	if len(pend) == 0 {
		return nil
	}
	if kind, partial := classifyMarker(pend); kind >= 0 || partial {
		return nil
	}
	return f.forward(pend)
}

func (f *TrailerFilter) forward(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	_, err := f.dst.Write(b)
	return err
}
