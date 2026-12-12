package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pkg/sftp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

// setup returns an SFTP client, the remote root and an empty local dir. The
// emulator serves the real filesystem, so both are local directories.
func setup(t *testing.T) (*sftp.Client, string, string) {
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
	local, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return c, srv.Root(), local
}

func write(t *testing.T, p, s string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func code(err error) string {
	var ce *core.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// noTemps fails if a temporary .sshmcp- file was left behind.
func noTemps(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		_ = filepath.WalkDir(d, func(p string, _ os.DirEntry, _ error) error {
			if strings.Contains(filepath.Base(p), ".sshmcp-") {
				t.Errorf("temporary file left: %s", p)
			}
			return nil
		})
	}
}

func TestUploadFileIntoDirAndRename(t *testing.T) {
	c, remote, local := setup(t)
	src := filepath.Join(local, "app.conf")
	write(t, src, "port=80\n", 0o640)

	res, err := Upload(context.Background(), c, src, remote, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(remote, "app.conf")
	if res.Dst != want || res.Files != 1 || res.Bytes != 8 {
		t.Fatalf("res = %+v", res)
	}
	if read(t, want) != "port=80\n" {
		t.Fatal("content mismatch")
	}
	if fi, _ := os.Stat(want); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v", fi.Mode())
	}
	// A new name; an existing target keeps its mode.
	if err := os.Chmod(want, 0o600); err != nil {
		t.Fatal(err)
	}
	write(t, src, "port=81\n", 0o644)
	if _, err := Upload(context.Background(), c, src, want, Options{}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(want); read(t, want) != "port=81\n" || fi.Mode().Perm() != 0o600 {
		t.Fatalf("overwrite: %q %v", read(t, want), fi.Mode())
	}
	noTemps(t, remote)
}

func TestUploadLargeBinary(t *testing.T) {
	c, remote, local := setup(t)
	data := make([]byte, 3<<20+17)
	_, _ = rand.Read(data)
	src := filepath.Join(local, "blob.bin")
	if err := os.WriteFile(src, data, 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(remote, "blob.bin")
	res, err := Upload(context.Background(), c, src, dst, Options{})
	if err != nil || res.Bytes != int64(len(data)) {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	got, _ := os.ReadFile(dst)
	if !bytes.Equal(got, data) {
		t.Fatal("upload corrupted data")
	}
	back := filepath.Join(local, "back.bin")
	res, err = Download(context.Background(), c, dst, back, Options{})
	if err != nil || res.Bytes != int64(len(data)) {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	got, _ = os.ReadFile(back)
	if !bytes.Equal(got, data) {
		t.Fatal("download corrupted data")
	}
}

func TestUploadTree(t *testing.T) {
	c, remote, local := setup(t)
	src := filepath.Join(local, "site")
	write(t, filepath.Join(src, "index.html"), "<h1>", 0o644)
	write(t, filepath.Join(src, "css", "a.css"), "a{}", 0o644)
	write(t, filepath.Join(src, "bin", "run.sh"), "#!/bin/sh\n", 0o755)
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}

	if _, err := Upload(context.Background(), c, src, remote, Options{}); code(err) != core.ErrBadRequest {
		t.Fatalf("directory without recursive: %v", err)
	}
	res, err := Upload(context.Background(), c, src, remote, Options{Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != 3 || res.Dirs != 3 || res.Dst != filepath.Join(remote, "site") {
		t.Fatalf("res = %+v", res)
	}
	if len(res.Skipped) != 1 || !strings.HasSuffix(res.Skipped[0], "link") {
		t.Fatalf("skipped = %v", res.Skipped)
	}
	if read(t, filepath.Join(remote, "site", "css", "a.css")) != "a{}" {
		t.Fatal("nested file missing")
	}
	if fi, _ := os.Stat(filepath.Join(remote, "site", "bin", "run.sh")); fi.Mode().Perm() != 0o755 {
		t.Fatalf("exec bit lost: %v", fi.Mode())
	}
	if _, err := os.Lstat(filepath.Join(remote, "site", "link")); err == nil {
		t.Fatal("symlink must not be copied")
	}
	// Copying again merges into the existing tree.
	if _, err := Upload(context.Background(), c, src, remote, Options{Recursive: true}); err != nil {
		t.Fatalf("second upload: %v", err)
	}
	noTemps(t, remote)
}

func TestDownloadTreeToNewName(t *testing.T) {
	c, remote, local := setup(t)
	write(t, filepath.Join(remote, "logs", "a.log"), "A", 0o644)
	write(t, filepath.Join(remote, "logs", "old", "b.log"), "B", 0o600)
	dst := filepath.Join(local, "copy")
	res, err := Download(context.Background(), c, filepath.Join(remote, "logs"), dst, Options{Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Dst != dst || res.Files != 2 || res.Dirs != 2 || res.Bytes != 2 {
		t.Fatalf("res = %+v", res)
	}
	if read(t, filepath.Join(dst, "old", "b.log")) != "B" {
		t.Fatal("nested file missing")
	}
	if fi, _ := os.Stat(filepath.Join(dst, "old", "b.log")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode())
	}
	noTemps(t, local)
}

func TestDestinationRules(t *testing.T) {
	c, remote, local := setup(t)
	src := filepath.Join(local, "f.txt")
	write(t, src, "x", 0o644)

	if _, err := Upload(context.Background(), c, src, filepath.Join(remote, "nodir")+"/", Options{}); code(err) != core.ErrNotFound {
		t.Fatalf("missing dir with slash: %v", err)
	}
	if _, err := Upload(context.Background(), c, src, filepath.Join(remote, "no", "such", "f"), Options{}); code(err) != core.ErrNotFound {
		t.Fatalf("missing parent: %v", err)
	}
	write(t, filepath.Join(remote, "file"), "y", 0o644)
	dir := filepath.Join(local, "d")
	write(t, filepath.Join(dir, "a"), "a", 0o644)
	if _, err := Upload(context.Background(), c, dir, filepath.Join(remote, "file"), Options{Recursive: true}); code(err) != core.ErrBadRequest {
		t.Fatalf("dir onto file: %v", err)
	}
	if _, err := Download(context.Background(), c, filepath.Join(remote, "missing"), local, Options{}); code(err) != core.ErrNotFound {
		t.Fatalf("missing source: %v", err)
	}
	// A file onto an existing directory of the same name inside dst.
	if err := os.Mkdir(filepath.Join(local, "file"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Download(context.Background(), c, filepath.Join(remote, "file"), local, Options{}); code(err) != core.ErrBadRequest {
		t.Fatalf("file onto dir: %v", err)
	}
}

func TestChecksRunBeforeCopying(t *testing.T) {
	c, remote, local := setup(t)
	src := filepath.Join(local, "tree")
	write(t, filepath.Join(src, "a"), "a", 0o644)
	write(t, filepath.Join(src, "secret", "id_rsa"), "KEY", 0o600)
	var checked []string
	deny := func(p string, write bool) error {
		checked = append(checked, p)
		if strings.HasSuffix(p, "id_rsa") {
			return core.Errf(core.ErrForbidden, "%s is sensitive", p)
		}
		return nil
	}
	_, err := Upload(context.Background(), c, src, remote, Options{Recursive: true, CheckLocal: deny})
	if code(err) != core.ErrForbidden {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(remote, "tree")); err == nil {
		t.Fatal("nothing may be copied when one path is denied")
	}
	checked = nil
	_, err = Upload(context.Background(), c, src, remote, Options{Recursive: true, CheckRemote: deny})
	if code(err) != core.ErrForbidden || !slices.Contains(checked, filepath.Join(remote, "tree", "a")) {
		t.Fatalf("err = %v, checked %v", err, checked)
	}
	_, err = Download(context.Background(), c, filepath.Join(remote, "nothing"), local, Options{CheckRemote: deny})
	if code(err) != core.ErrNotFound {
		t.Fatalf("err = %v", err)
	}
}

func TestMaxFiles(t *testing.T) {
	c, remote, local := setup(t)
	for _, n := range []string{"a", "b", "c"} {
		write(t, filepath.Join(local, "t", n), n, 0o644)
	}
	_, err := Upload(context.Background(), c, filepath.Join(local, "t"), remote, Options{Recursive: true, MaxFiles: 3})
	if code(err) != core.ErrBadRequest || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("err = %v", err)
	}
}

func TestCancelledContext(t *testing.T) {
	c, remote, local := setup(t)
	src := filepath.Join(local, "f")
	write(t, src, "x", 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Upload(ctx, c, src, remote, Options{}); err == nil {
		t.Fatal("want error")
	}
	if _, err := os.Stat(filepath.Join(remote, "f")); err == nil {
		t.Fatal("cancelled upload wrote the file")
	}
}
