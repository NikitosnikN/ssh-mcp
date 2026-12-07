//go:build live

package livetest

import (
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/sftpfs"
)

func TestLiveSFTPTiming(t *testing.T) {
	e := newEnv(t)
	step := func(name string, f func()) {
		start := time.Now()
		f()
		t.Logf("%-10s %v", name, time.Since(start))
	}
	var fs *sftpfs.FS
	step("open", func() {
		c, err := e.pool.SFTP(ctxT(t, 30*time.Second), e.tgt)
		if err != nil {
			t.Fatal(err)
		}
		fs = &sftpfs.FS{C: c, Cwd: e.tmp}
	})
	step("write", func() { _, _ = fs.Write("a.txt", "x\n", 0o644) })
	step("patch", func() { _, _ = fs.Patch("a.txt", "x", "y") })
	step("read", func() { _, _ = fs.Read("a.txt", "") })
	step("ls", func() { _, _ = fs.Ls(".") })
	step("ls /etc", func() { _, _ = fs.Ls("/etc") })
	step("stat", func() { _, _ = fs.Stat([]string{"a.txt", "/etc/passwd"}) })
	step("readbin", func() {
		s, err := fs.Read("/usr/bin/ls", "")
		t.Logf("binary: %q %v", s, err)
	})
}
