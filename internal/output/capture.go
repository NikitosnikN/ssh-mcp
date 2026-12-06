package output

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"sync"
)

// stream data of one finished output stream (stdout or stderr).
type streamData struct {
	path    string
	size    int64
	lines   int
	spilled bool // streamed to disk; only head/tail windows were kept in memory
	// fileTrunc is set when the on-disk copy stops at the storage limit.
	fileTrunc bool
	// mem holds the data only when it could not be (fully) written to disk.
	mem        []byte
	head, tail []byte // windows, only for spilled streams
	fileBytes  int64  // bytes actually written to disk
}

// capture receives the bytes of one stream. Small streams are buffered in
// memory; once they exceed inlineMax they are streamed to a file and only a
// head and a tail window stay in memory.
type capture struct {
	mu        sync.Mutex
	path      string
	inlineMax int64
	fileLimit int64
	winCap    int
	usage     func(int64)

	mem        []byte
	spilled    bool
	f          *os.File
	bw         *bufio.Writer
	size       int64
	newlines   int64
	last       byte
	head, tail []byte
	fileBytes  int64
	fileTrunc  bool
	ferr       error
	done       bool
}

func newCapture(path string, inlineMax, fileLimit int64, usage func(int64)) *capture {
	win := int(inlineMax / 2)
	if win < 256 {
		win = 256
	}
	return &capture{path: path, inlineMax: inlineMax, fileLimit: fileLimit, winCap: win, usage: usage}
}

func (c *capture) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return 0, io.ErrClosedPipe
	}
	c.size += int64(len(p))
	c.newlines += int64(bytes.Count(p, []byte{'\n'}))
	c.last = p[len(p)-1]

	if !c.spilled {
		if c.size <= c.inlineMax {
			c.mem = append(c.mem, p...)
			return len(p), nil
		}
		c.spill()
	}
	c.updateWindows(p)
	c.writeFile(p)
	return len(p), nil
}

// spill moves the in-memory buffer to a file and starts the windows.
func (c *capture) spill() {
	c.spilled = true
	c.head = append([]byte(nil), c.mem[:min(len(c.mem), c.winCap)]...)
	from := max(0, len(c.mem)-c.winCap)
	c.tail = append([]byte(nil), c.mem[from:]...)
	f, err := os.OpenFile(c.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		c.ferr = err
		c.mem = nil
		return
	}
	c.f = f
	c.bw = bufio.NewWriterSize(f, 64<<10)
	mem := c.mem
	c.mem = nil
	c.writeFile(mem)
}

// updateWindows is called with the chunk p already counted in size; for the
// chunk that triggered the spill the windows were built from mem, which does
// not contain p yet, so p is always appended here.
func (c *capture) updateWindows(p []byte) {
	if len(c.head) < c.winCap {
		c.head = append(c.head, p[:min(len(p), c.winCap-len(c.head))]...)
	}
	if len(p) >= c.winCap {
		c.tail = append(c.tail[:0], p[len(p)-c.winCap:]...)
		return
	}
	c.tail = append(c.tail, p...)
	if len(c.tail) > 2*c.winCap {
		n := copy(c.tail, c.tail[len(c.tail)-c.winCap:])
		c.tail = c.tail[:n]
	}
}

func (c *capture) writeFile(p []byte) {
	if c.bw == nil || c.ferr != nil || len(p) == 0 {
		return
	}
	if c.fileLimit > 0 {
		allowed := c.fileLimit - c.fileBytes
		if allowed <= 0 {
			c.fileTrunc = true
			return
		}
		if int64(len(p)) > allowed {
			p = p[:allowed]
			c.fileTrunc = true
		}
	}
	n, err := c.bw.Write(p)
	c.fileBytes += int64(n)
	if c.usage != nil {
		c.usage(int64(n))
	}
	if err != nil {
		c.ferr = err
	}
}

// finish flushes the stream and returns its immutable description.
func (c *capture) finish() (*streamData, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.done = true
	if len(c.tail) > c.winCap {
		c.tail = append([]byte(nil), c.tail[len(c.tail)-c.winCap:]...)
	}
	sd := &streamData{path: c.path, size: c.size, spilled: c.spilled}
	sd.lines = int(c.newlines)
	if c.size > 0 && c.last != '\n' {
		sd.lines++
	}
	var err error
	if c.spilled {
		if c.bw != nil {
			if e := c.bw.Flush(); e != nil && c.ferr == nil {
				c.ferr = e
			}
			if e := c.f.Close(); e != nil && c.ferr == nil {
				c.ferr = e
			}
		}
		sd.head, sd.tail = c.head, c.tail
		sd.fileBytes, sd.fileTrunc = c.fileBytes, c.fileTrunc
		err = c.ferr
		if c.f == nil && err != nil {
			sd.path = ""
		}
		return sd, err
	}
	if c.size == 0 {
		sd.path = ""
		return sd, nil
	}
	if e := os.WriteFile(c.path, c.mem, 0o600); e != nil {
		sd.mem = c.mem
		sd.path = ""
		return sd, e
	}
	sd.fileBytes = c.size
	if c.usage != nil {
		c.usage(c.size)
	}
	return sd, nil
}

// open returns a reader over the stored stream.
func (sd *streamData) open() (io.ReadCloser, error) {
	if sd.size == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if sd.mem != nil {
		return io.NopCloser(bytes.NewReader(sd.mem)), nil
	}
	if sd.path == "" {
		return nil, io.ErrUnexpectedEOF
	}
	return os.Open(sd.path)
}
