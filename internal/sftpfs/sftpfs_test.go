package sftpfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pkg/sftp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func newFS(t *testing.T) (*FS, string) {
	t.Helper()
	srv := sshtest.New(t, sshtest.WithSFTP())
	conn, err := srv.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c, err := sftp.NewClient(conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &FS{C: c, Cwd: srv.Root()}, srv.Root()
}

func writeLocal(t *testing.T, p, s string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func numberedLines(n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "line%d\n", i)
	}
	return b.String()
}

func errCode(err error) string {
	var e *core.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestResolve(t *testing.T) {
	f := &FS{Cwd: "/home/u"}
	for in, want := range map[string]string{
		"a/b":      "/home/u/a/b",
		"../x":     "/home/x",
		"/etc/./p": "/etc/p",
		"~/f":      "~/f",
	} {
		if got := f.Resolve(in); got != want {
			t.Errorf("Resolve(%q)=%q want %q", in, got, want)
		}
	}
	if got := (&FS{}).Resolve("a/../b"); got != "b" {
		t.Errorf("no cwd: %q", got)
	}
}

func TestRead(t *testing.T) {
	f, root := newFS(t)
	writeLocal(t, filepath.Join(root, "t.txt"), numberedLines(100), 0o644)
	writeLocal(t, filepath.Join(root, "bin"), "ab\x00cd", 0o644)
	writeLocal(t, filepath.Join(root, "empty"), "", 0o644)
	tests := []struct {
		name, path, lines string
		has, not          []string
	}{
		{"full", "t.txt", "", []string{"t.txt (100 lines", "1: line1\n", "100: line100"}, nil},
		{"range", "t.txt", "10-12", []string{"10: line10", "12: line12"}, []string{"9: ", "13: ", "more lines"}},
		{"single", "t.txt", "7", []string{"7: line7"}, []string{"8: "}},
		{"tail", "t.txt", "-3", []string{"98: line98", "100: line100"}, []string{"97: ", "more lines"}},
		{"open", "t.txt", "99-", []string{"99: line99", "100: line100"}, []string{"98: "}},
		{"beyond", "t.txt", "500-", []string{"beyond end of file"}, nil},
		{"binary", "bin", "", []string{"binary file, 5 bytes"}, nil},
		{"empty", "empty", "", []string{"0 lines"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := f.Read(tc.path, tc.lines)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tc.has {
				if !strings.Contains(out, s) {
					t.Errorf("missing %q in:\n%s", s, out)
				}
			}
			for _, s := range tc.not {
				if strings.Contains(out, s) {
					t.Errorf("unexpected %q in:\n%s", s, out)
				}
			}
		})
	}
}

func TestReadTruncation(t *testing.T) {
	f, root := newFS(t)
	writeLocal(t, filepath.Join(root, "big"), numberedLines(1000), 0o644)
	out, err := f.Read("big", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "200: line200") || strings.Contains(out, "201: ") ||
		!strings.Contains(out, "… 800 more lines, use lines=\"201-\"") {
		t.Errorf("line cap:\n%s", out)
	}
	f.MaxRead = 100
	out, _ = f.Read("big", "")
	if !strings.Contains(out, "more lines") || strings.Contains(out, "50: ") {
		t.Errorf("byte cap:\n%s", out)
	}
}

func TestReadErrors(t *testing.T) {
	f, root := newFS(t)
	if _, err := f.Read("nope", ""); errCode(err) != core.ErrNotFound {
		t.Errorf("missing: %v", err)
	}
	if _, err := f.Read(root, ""); errCode(err) != core.ErrBadRequest {
		t.Errorf("dir: %v", err)
	}
	for _, l := range []string{"x", "0-5", "5-2", "-0", "a-b"} {
		if _, err := f.Read("nope", l); errCode(err) != core.ErrBadRequest {
			t.Errorf("lines %q: %v", l, err)
		}
	}
}
