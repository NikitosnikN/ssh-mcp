package sftpfs

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const (
	scanCap     = 32 << 20 // refuse to scan files larger than this
	maxLineLen  = 4096     // longer lines are cut in the output
	binarySniff = 8000
)

// lineSpec is a parsed `lines` argument. tail > 0 means "last N lines";
// otherwise start..end (1-based, end == 0 means open-ended).
type lineSpec struct{ start, end, tail int }

func parseLines(s string) (lineSpec, error) {
	s = strings.TrimSpace(s)
	bad := func() (lineSpec, error) {
		return lineSpec{}, core.Errf(core.ErrBadRequest, "invalid lines %q (use \"10-50\", \"-20\", \"100-\" or \"7\")", s)
	}
	if s == "" {
		return lineSpec{start: 1}, nil
	}
	if strings.HasPrefix(s, "-") {
		n, err := strconv.Atoi(s[1:])
		if err != nil || n <= 0 {
			return bad()
		}
		return lineSpec{tail: n}, nil
	}
	a, b, found := strings.Cut(s, "-")
	st, err := strconv.Atoi(a)
	if err != nil || st <= 0 {
		return bad()
	}
	if !found {
		return lineSpec{start: st, end: st}, nil
	}
	if b == "" {
		return lineSpec{start: st}, nil
	}
	en, err := strconv.Atoi(b)
	if err != nil || en < st {
		return bad()
	}
	return lineSpec{start: st, end: en}, nil
}

type numbered struct {
	n    int
	text string
}

// Read returns a numbered view of (a range of) a text file.
func (f *FS) Read(p, lines string) (string, error) {
	spec, err := parseLines(lines)
	if err != nil {
		return "", err
	}
	full := f.Resolve(p)
	fi, err := f.C.Stat(full)
	if err != nil {
		return "", wrapErr("read", full, err)
	}
	if fi.IsDir() {
		return "", core.Errf(core.ErrBadRequest, "read: %s is a directory (use action ls)", full)
	}
	if fi.Size() > scanCap {
		return "", core.Errf(core.ErrBadRequest, "read: %s is too large (%s); use run with head/tail/sed", full, humanSize(fi.Size()))
	}
	file, err := f.C.Open(full)
	if err != nil {
		return "", wrapErr("read", full, err)
	}
	defer file.Close()

	br := bufio.NewReaderSize(file, 64<<10)
	head, _ := br.Peek(binarySniff)
	if bytes.IndexByte(head, 0) >= 0 {
		return fmt.Sprintf("%s: binary file, %d bytes", full, fi.Size()), nil
	}

	maxLines := f.maxLines()
	sel, total, err := collect(br, spec, maxLines)
	if err != nil {
		return "", wrapErr("read", full, err)
	}
	return f.render(full, fi.Size(), spec, sel, total), nil
}

// collect streams the file, keeping only the lines the spec may need.
func collect(r *bufio.Reader, spec lineSpec, maxLines int) ([]numbered, int, error) {
	var sel []numbered
	total := 0
	keepTail := spec.tail
	if keepTail > maxLines {
		keepTail = maxLines
	}
	for {
		line, err := r.ReadString('\n')
		if line == "" && err != nil {
			if err == io.EOF {
				return sel, total, nil
			}
			return nil, 0, err
		}
		total++
		text := strings.TrimRight(line, "\r\n")
		if len(text) > maxLineLen {
			text = text[:maxLineLen] + "…"
		}
		switch {
		case spec.tail > 0:
			sel = append(sel, numbered{total, text})
			if len(sel) > keepTail {
				sel = sel[1:]
			}
		case total >= spec.start && total < spec.start+maxLines && (spec.end == 0 || total <= spec.end):
			sel = append(sel, numbered{total, text})
		}
		if err != nil {
			if err == io.EOF {
				return sel, total, nil
			}
			return nil, 0, err
		}
	}
}

func (f *FS) render(full string, size int64, spec lineSpec, sel []numbered, total int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%d lines, %s)\n", full, total, humanSize(size))
	if total == 0 {
		return b.String()
	}
	if len(sel) == 0 {
		fmt.Fprintf(&b, "… start line %d is beyond end of file (%d lines)\n", spec.start, total)
		return b.String()
	}
	budget := f.maxRead()
	shown := 0
	for _, l := range sel {
		cost := int64(len(l.text) + 8)
		if shown > 0 && cost > budget {
			break
		}
		budget -= cost
		fmt.Fprintf(&b, "%d: %s\n", l.n, l.text)
		shown++
	}
	last := sel[shown-1].n
	reqEnd := total
	if spec.end > 0 && spec.end < total {
		reqEnd = spec.end
	}
	if spec.tail > 0 {
		reqEnd = total
	}
	if more := reqEnd - last; more > 0 {
		fmt.Fprintf(&b, "… %d more lines, use lines=\"%d-\"\n", more, last+1)
	}
	return b.String()
}
