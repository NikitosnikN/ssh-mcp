package session

import (
	"bytes"
	"io"
	"sync"
)

// maxTrailer bounds how much is held back while waiting for the closing
// marker; anything longer is not a trailer.
const maxTrailer = 8 << 10

// TrailerFilter wraps the stderr writer of a wrapped command: it removes the
// cwd trailer (even when split across Write calls) and remembers the
// directory it carried. Call Close after the command ended.
type TrailerFilter struct {
	dst io.Writer

	mu   sync.Mutex
	pend []byte
	cwd  string
	seen bool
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
		switch {
		case len(rest) < len(trailerPrefix):
			if !bytes.HasPrefix([]byte(trailerPrefix), rest) {
				if err := f.forward(rest[:1]); err != nil {
					return len(p), err
				}
				data = rest[1:]
				continue
			}
			f.pend = append([]byte(nil), rest...)
			return len(p), nil
		case !bytes.HasPrefix(rest, []byte(trailerPrefix)):
			if err := f.forward(rest[:1]); err != nil {
				return len(p), err
			}
			data = rest[1:]
		default:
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
			f.cwd = string(rest[len(trailerPrefix) : j+1])
			f.seen = true
			data = rest[j+2:]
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
	if len(pend) == 0 || bytes.HasPrefix(pend, []byte(trailerPrefix)) ||
		bytes.HasPrefix([]byte(trailerPrefix), pend) {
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
