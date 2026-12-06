package output

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Stream names accepted by Output methods and core.OutputRequest.Stream.
const (
	StreamStdout = "stdout"
	StreamStderr = "stderr"
	StreamBoth   = "both"
)

// maxLineBytes caps a single line when scanning stored output.
const maxLineBytes = 1 << 20

// Output is a finished, stored command output. It is immutable except for
// the eviction flag.
type Output struct {
	ID string
	Meta
	Exit        int
	Duration    time.Duration
	StdoutBytes int64
	StderrBytes int64
	StdoutLines int
	StderrLines int

	store          *Store
	ss             *SessionStore
	stdout, stderr *streamData
	disk           int64
	gone           atomic.Bool
}

// outJSON is the on-disk form of the output metadata (out/oN.json).
type outJSON struct {
	ID          string    `json:"id"`
	Session     string    `json:"session"`
	Host        string    `json:"host"`
	Cmd         string    `json:"cmd"`
	Started     time.Time `json:"started"`
	Exit        int       `json:"exit"`
	DurationMS  int64     `json:"duration_ms"`
	StdoutBytes int64     `json:"stdout_bytes"`
	StderrBytes int64     `json:"stderr_bytes"`
	StdoutLines int       `json:"stdout_lines"`
	StderrLines int       `json:"stderr_lines"`
}

func newOutJSON(o *Output) outJSON {
	return outJSON{
		ID: o.ID, Session: o.Session, Host: o.Host, Cmd: o.Cmd, Started: o.Started,
		Exit: o.Exit, DurationMS: o.Duration.Milliseconds(),
		StdoutBytes: o.StdoutBytes, StderrBytes: o.StderrBytes,
		StdoutLines: o.StdoutLines, StderrLines: o.StderrLines,
	}
}

func (m outJSON) toOutput() *Output {
	return &Output{
		ID:   m.ID,
		Meta: Meta{Session: m.Session, Host: m.Host, Cmd: m.Cmd, Started: m.Started},
		Exit: m.Exit, Duration: time.Duration(m.DurationMS) * time.Millisecond,
		StdoutBytes: m.StdoutBytes, StderrBytes: m.StderrBytes,
		StdoutLines: m.StdoutLines, StderrLines: m.StderrLines,
	}
}

// loadStream rebuilds the description of a stream from its file.
func (ss *SessionStore) loadStream(id, ext string, size int64, lines int) *streamData {
	sd := &streamData{size: size, lines: lines}
	if size == 0 {
		return sd
	}
	p := filepath.Join(ss.dir, "out", id+ext)
	st, err := os.Stat(p)
	if err != nil {
		return sd // file lost: reads fail with an error
	}
	sd.path, sd.fileBytes = p, st.Size()
	if st.Size() > ss.store.inlineMax {
		sd.spilled = true
		win := int64(max(256, ss.store.inlineMax/2))
		if f, err := os.Open(p); err == nil {
			defer f.Close()
			sd.head = make([]byte, min(win, st.Size()))
			n, _ := f.ReadAt(sd.head, 0)
			sd.head = sd.head[:n]
			off := max(0, st.Size()-win)
			sd.tail = make([]byte, st.Size()-off)
			n, _ = f.ReadAt(sd.tail, off)
			sd.tail = sd.tail[:n]
		}
	}
	return sd
}

// removeFiles deletes the files of the output.
func (o *Output) removeFiles() {
	base := filepath.Join(o.ss.dir, "out", o.ID)
	for _, ext := range []string{".out", ".err", ".json"} {
		_ = os.Remove(base + ext)
	}
}

func (o *Output) stream(name string) (*streamData, error) {
	if o.gone.Load() {
		return nil, core.Errf(core.ErrNotFound, "output %s is gone: evicted or its session was closed", o.ID)
	}
	switch name {
	case "", StreamStdout:
		return o.stdout, nil
	case StreamStderr:
		return o.stderr, nil
	}
	return nil, core.Errf(core.ErrBadRequest, "unknown stream %q (use stdout, stderr or both)", name)
}

// Open returns a reader over the full stored stream ("stdout" or "stderr").
func (o *Output) Open(stream string) (io.ReadCloser, error) {
	sd, err := o.stream(stream)
	if err != nil {
		return nil, err
	}
	r, err := sd.open()
	if err != nil {
		if o.gone.Load() || os.IsNotExist(err) {
			return nil, core.Errf(core.ErrNotFound, "output %s is gone: stored data was removed", o.ID)
		}
		return nil, err
	}
	return r, nil
}

// Read returns the whole stream. For huge outputs prefer Open, Head or Tail.
func (o *Output) Read(stream string) ([]byte, error) {
	r, err := o.Open(stream)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// Stdout returns the whole stored stdout.
func (o *Output) Stdout() ([]byte, error) { return o.Read(StreamStdout) }

// Stderr returns the whole stored stderr.
func (o *Output) Stderr() ([]byte, error) { return o.Read(StreamStderr) }

// Head returns the first n lines of a stream (raw, without shaping).
func (o *Output) Head(stream string, n int) ([]string, error) {
	r, err := o.Open(stream)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var out []string
	err = eachLine(r, func(_ int, l string) bool {
		out = append(out, l)
		return len(out) < n
	})
	if n <= 0 {
		return nil, err
	}
	return out, err
}

// Tail returns the last n lines of a stream (raw, without shaping).
func (o *Output) Tail(stream string, n int) ([]string, error) {
	if n <= 0 {
		return nil, nil
	}
	r, err := o.Open(stream)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	ring := make([]string, 0, n)
	pos := 0
	err = eachLine(r, func(_ int, l string) bool {
		if len(ring) < n {
			ring = append(ring, l)
		} else {
			ring[pos] = l
			pos = (pos + 1) % n
		}
		return true
	})
	out := append(append([]string(nil), ring[pos:]...), ring[:pos]...)
	return out, err
}

// ShapeStream shapes one stream ("stdout" or "stderr"). Streams that were
// spilled to disk are shaped from their in-memory head/tail windows, so the
// cost does not depend on the output size.
func (o *Output) ShapeStream(stream string, so ShapeOpts) (Shaped, error) {
	sd, err := o.stream(stream)
	if err != nil {
		return Shaped{}, err
	}
	if so.OutID == "" {
		so.OutID = o.ID
	}
	if sd.spilled && len(sd.head)+len(sd.tail) < int(sd.size) && len(sd.head) > 0 {
		head := sd.head
		if i := bytes.LastIndexByte(head, '\n'); i >= 0 {
			head = head[:i+1]
		}
		tail := sd.tail
		if i := bytes.IndexByte(tail, '\n'); i >= 0 {
			tail = tail[i+1:]
		}
		hl := prepareLines(head, so)
		tl := prepareLines(tail, so)
		seen := countLines(head) + countLines(tail)
		gap := max(1, sd.lines-seen)
		lines := make([]string, 0, len(hl)+len(tl)+1)
		lines = append(lines, hl...)
		gapIdx := len(lines)
		lines = append(lines, omissionMarker(gap, so.OutID))
		lines = append(lines, tl...)
		return finishShape(lines, gapIdx, gap, int(sd.size), so), nil
	}
	b, err := o.Read(stream)
	if err != nil {
		return Shaped{}, err
	}
	return Shape(b, so), nil
}

func countLines(b []byte) int {
	n := bytes.Count(b, []byte{'\n'})
	if len(b) > 0 && b[len(b)-1] != '\n' {
		n++
	}
	return n
}

// eachLine calls fn for every line of r (1-based number, no line terminator).
// Lines longer than maxLineBytes are cut. fn returns false to stop.
func eachLine(r io.Reader, fn func(n int, line string) bool) error {
	br := bufio.NewReaderSize(r, 64<<10)
	n := 0
	var buf []byte
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err != nil {
			if err == io.EOF {
				if len(buf) > 0 {
					n++
					fn(n, string(buf))
				}
				return nil
			}
			return err
		}
		if len(buf)+len(chunk) <= maxLineBytes {
			buf = append(buf, chunk...)
		}
		if isPrefix {
			continue
		}
		n++
		line := string(buf)
		buf = buf[:0]
		if !fn(n, line) {
			return nil
		}
	}
}

// String describes the output for debugging.
func (o *Output) String() string {
	return fmt.Sprintf("%s(%s exit=%d out=%dB err=%dB)", o.ID, o.Cmd, o.Exit, o.StdoutBytes, o.StderrBytes)
}
