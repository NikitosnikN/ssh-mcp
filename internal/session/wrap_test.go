package session

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestQuote(t *testing.T) {
	tests := map[string]string{
		"":          `''`,
		"abc":       `'abc'`,
		"a b":       `'a b'`,
		"it's":      `'it'\''s'`,
		"'":         `''\'''`,
		"$HOME `x`": "'$HOME `x`'",
	}
	for in, want := range tests {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestWrapShape(t *testing.T) {
	got := Wrap("/srv/app", map[string]string{"B": "2", "A": "it's"}, "echo hi")
	want := "printf '\\036SSHMCP-PID %s\\036' \"$$\" >&2\n" +
		"cd -- '/srv/app' || exit 201\n" +
		"export A='it'\\''s'\nexport B='2'\n" +
		"echo hi\n__rc=$?; printf '\\036SSHMCP %s\\036' \"$PWD\" >&2; exit $__rc"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if g := Wrap("", nil, "true"); strings.Contains(g, "cd --") {
		t.Errorf("empty cwd must not emit cd: %q", g)
	}
	if g := Wrap("~/x y", nil, "true"); !strings.Contains(g, "\n"+`cd -- "$HOME"/'x y'`) {
		t.Errorf("tilde handling: %q", g)
	}
}

func TestValidEnvKey(t *testing.T) {
	for k, want := range map[string]bool{
		"FOO": true, "_a1": true, "1A": false, "A-B": false, "": false, "A=B": false, "A B": false, "A;rm": false,
	} {
		if ValidEnvKey(k) != want {
			t.Errorf("ValidEnvKey(%q) != %v", k, want)
		}
	}
}

// Run the wrapper through a real bash with awkward directory names and values.
func TestWrapBash(t *testing.T) {
	root := t.TempDir()
	names := []string{"plain", "with space", "it's", `dq"uote`, "dollar$HOME", "back`tick`", "semi;colon", "new\nline", "ünï"}
	for _, n := range names {
		dir := filepath.Join(root, n)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		env := map[string]string{"V": n, "W": "a'b\"c$d"}
		script := Wrap(dir, env, `printf '%s|%s' "$V" "$W"; pwd`)
		var out, errb bytes.Buffer
		cmd := exec.Command("bash", "-c", script)
		cmd.Stdout, cmd.Stderr = &out, &errb
		if err := cmd.Run(); err != nil {
			t.Fatalf("%q: %v (%s)", n, err, errb.String())
		}
		want := n + "|a'b\"c$d" + dir + "\n"
		if out.String() != want {
			t.Errorf("%q: stdout %q, want %q", n, out.String(), want)
		}
		var sink bytes.Buffer
		f := NewTrailerFilter(&sink)
		_, _ = f.Write(errb.Bytes())
		_ = f.Close()
		if cwd, ok := f.Cwd(); !ok || cwd != dir {
			t.Errorf("%q: trailer cwd %q ok=%v", n, cwd, ok)
		}
		if pid, ok := f.Pid(); !ok || pid != cmd.Process.Pid {
			t.Errorf("%q: pid marker %d ok=%v, want %d", n, pid, ok, cmd.Process.Pid)
		}
		if sink.Len() != 0 {
			t.Errorf("%q: leaked %q", n, sink.String())
		}
	}
}

func TestWrapCwdMissing(t *testing.T) {
	script := Wrap(filepath.Join(t.TempDir(), "nope"), nil, "echo should-not-run")
	var out, errb bytes.Buffer
	cmd := exec.Command("bash", "-c", script)
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != ExitCwdGone {
		t.Fatalf("want exit 201, got %v", err)
	}
	if out.Len() != 0 || strings.Contains(errb.String(), "SSHMCP ") {
		t.Errorf("unexpected output %q / %q", out.String(), errb.String())
	}
}
