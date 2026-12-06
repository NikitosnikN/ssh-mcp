package sftpfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func TestLs(t *testing.T) {
	f, root := newFS(t)
	writeLocal(t, filepath.Join(root, "b.txt"), "hello", 0o640)
	if err := os.Mkdir(filepath.Join(root, "adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b.txt", filepath.Join(root, "lnk")); err != nil {
		t.Fatal(err)
	}
	out, err := f.Ls("")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 {
		t.Fatalf("want header+3 entries:\n%s", out)
	}
	for i, want := range []string{"d 0755 ", "adir/"} {
		if !strings.Contains(lines[1], want) {
			t.Errorf("dir line %d missing %q: %s", i, want, lines[1])
		}
	}
	if !strings.Contains(lines[2], "- 0640 ") || !strings.HasSuffix(lines[2], " b.txt") || !strings.Contains(lines[2], " 5B ") {
		t.Errorf("file line: %s", lines[2])
	}
	if !strings.HasPrefix(lines[3], "l ") || !strings.HasSuffix(lines[3], " lnk -> b.txt") {
		t.Errorf("symlink line: %s", lines[3])
	}
	if _, err := f.Ls("missing"); errCode(err) != core.ErrNotFound {
		t.Errorf("missing: %v", err)
	}
	if out, err := f.Ls("b.txt"); err != nil || !strings.Contains(out, "b.txt") {
		t.Errorf("ls file: %q %v", out, err)
	}
}

func TestLsCap(t *testing.T) {
	f, root := newFS(t)
	for i := 0; i < 510; i++ {
		writeLocal(t, filepath.Join(root, "f"+strings.Repeat("0", 3)+string(rune('a'+i%26))+strings.Repeat("x", i/26)), "", 0o644)
	}
	out, err := f.Ls(".")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "510 entries") || !strings.Contains(out, "… 10 more entries") {
		t.Errorf("cap note missing:\n%s", out[len(out)-200:])
	}
}

func TestStat(t *testing.T) {
	f, root := newFS(t)
	writeLocal(t, filepath.Join(root, "a"), "12345", 0o600)
	out, err := f.Stat([]string{"a", "nope", root})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "- 0600 ") ||
		!strings.HasSuffix(lines[1], "/nope: not found") || !strings.Contains(lines[2], " d 0") {
		t.Errorf("stat:\n%s", out)
	}
	if _, err := f.Stat(nil); errCode(err) != core.ErrBadRequest {
		t.Errorf("empty: %v", err)
	}
}

func tempLeftovers(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, e := range ents {
		if strings.Contains(e.Name(), ".sshmcp-") {
			left = append(left, e.Name())
		}
	}
	return left
}

func TestWrite(t *testing.T) {
	f, root := newFS(t)
	p := filepath.Join(root, "new.txt")

	msg, err := f.Write("new.txt", "hello\n", 0)
	if err != nil || msg != "wrote "+p+" (6 bytes)" {
		t.Fatalf("new: %q %v", msg, err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o644 {
		t.Errorf("default mode %v", st.Mode().Perm())
	}

	writeLocal(t, p, "old", 0o600)
	if _, err := f.Write("new.txt", "replaced", 0); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	st, _ = os.Stat(p)
	if string(b) != "replaced" || st.Mode().Perm() != 0o600 {
		t.Errorf("overwrite: %q %v", b, st.Mode().Perm())
	}

	if _, err := f.Write("new.txt", "x", 0o755); err != nil {
		t.Fatal(err)
	}
	st, _ = os.Stat(p)
	if st.Mode().Perm() != 0o755 {
		t.Errorf("explicit mode %v", st.Mode().Perm())
	}
	if l := tempLeftovers(t, root); len(l) != 0 {
		t.Errorf("temp files left: %v", l)
	}
	if _, err := f.Write("nodir/x", "x", 0); errCode(err) != core.ErrNotFound {
		t.Errorf("missing dir: %v", err)
	}
	if _, err := f.Write(root, "x", 0); errCode(err) != core.ErrBadRequest {
		t.Errorf("dir target: %v", err)
	}
}

func TestWriteThroughSymlink(t *testing.T) {
	f, root := newFS(t)
	writeLocal(t, filepath.Join(root, "real"), "a", 0o644)
	if err := os.Symlink("real", filepath.Join(root, "ln")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write("ln", "b", 0); err != nil {
		t.Fatal(err)
	}
	if li, _ := os.Lstat(filepath.Join(root, "ln")); li.Mode()&os.ModeSymlink == 0 {
		t.Error("symlink replaced")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "real")); string(b) != "b" {
		t.Errorf("real: %q", b)
	}
}

func TestPatch(t *testing.T) {
	f, root := newFS(t)
	p := filepath.Join(root, "p.txt")
	writeLocal(t, p, "one\ntwo\nthree\ntwo2\n", 0o640)

	msg, err := f.Patch("p.txt", "three\n", "3a\n3b\n")
	if err != nil || msg != "patched "+p+": -1 +2 lines" {
		t.Fatalf("patch: %q %v", msg, err)
	}
	b, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if string(b) != "one\ntwo\n3a\n3b\ntwo2\n" || st.Mode().Perm() != 0o640 {
		t.Errorf("content %q mode %v", b, st.Mode().Perm())
	}
	if _, err := f.Patch("p.txt", "absent", "x"); errCode(err) != core.ErrBadRequest ||
		!strings.Contains(err.Error(), "not found") {
		t.Errorf("not found: %v", err)
	}
	if _, err := f.Patch("p.txt", "two", "x"); errCode(err) != core.ErrBadRequest ||
		!strings.Contains(err.Error(), "2 times") {
		t.Errorf("multiple: %v", err)
	}
	if _, err := f.Patch("p.txt", "", "x"); errCode(err) != core.ErrBadRequest {
		t.Errorf("empty old: %v", err)
	}
	if _, err := f.Patch("missing", "a", "b"); errCode(err) != core.ErrNotFound {
		t.Errorf("missing file: %v", err)
	}
	if l := tempLeftovers(t, root); len(l) != 0 {
		t.Errorf("temp files left: %v", l)
	}
}
