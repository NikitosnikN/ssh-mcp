package exec

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func readPid(t *testing.T, file string) int {
	t.Helper()
	var pid int
	eventually(t, 5*time.Second, "pid file "+file, func() bool {
		b, _ := os.ReadFile(file)
		n, err := strconv.Atoi(strings.TrimSpace(string(b)))
		pid = n
		return err == nil && n > 1
	})
	return pid
}

func alive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

func gone(t *testing.T, what string, pid int) {
	t.Helper()
	eventually(t, 5*time.Second, what+" must be gone", func() bool { return !alive(pid) })
}

// With signal requests ignored (OpenSSH serving root) and channel close not
// killing anything, a timeout or cancellation must still end the remote tree.
func TestKillWhenSSHSignalsIgnored(t *testing.T) {
	// The child is not an exec of the shell, so it needs tree/group killing.
	script := func(dir string) string {
		return "sleep 30 & echo $! > " + filepath.Join(dir, "child") + "; sleep 31"
	}
	tests := []struct {
		name string
		req  func(dir string) core.RunRequest
		ctx  func(t *testing.T) (context.Context, context.CancelFunc)
		want string
	}{
		{"command timeout", func(d string) core.RunRequest {
			return core.RunRequest{Timeout: "700ms", Cmds: cmds(script(d))}
		}, nil, "timeout"},
		{"total timeout", func(d string) core.RunRequest {
			return core.RunRequest{TotalTimeout: "700ms", Cmds: cmds(script(d))}
		}, nil, "timeout"},
		{"fail_fast sibling", func(d string) core.RunRequest {
			return core.RunRequest{Parallel: true, OnError: core.OnErrorFailFast, Cmds: cmds(script(d), "sleep 0.5; exit 3")}
		}, nil, "cancelled"},
		{"context cancel", func(d string) core.RunRequest {
			return core.RunRequest{Cmds: cmds(script(d))}
		}, func(t *testing.T) (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 700*time.Millisecond)
		}, "cancelled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, sshtest.WithIgnoreSignals())
			dir := t.TempDir()
			ctx, cancel := ctxT(t), func() {}
			if tt.ctx != nil {
				ctx, cancel = tt.ctx(t)
			}
			defer cancel()
			start := time.Now()
			res, err := e.run.Run(ctx, e.sess, tt.req(dir), nil)
			if err != nil {
				t.Fatal(err)
			}
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("took %v", d)
			}
			var got bool
			for _, c := range res.Cmds {
				got = got || c.Status == tt.want
			}
			if !got {
				t.Errorf("no %s status:\n%s", tt.want, res.Text)
			}
			child := readPid(t, filepath.Join(dir, "child"))
			gone(t, "child sleep", child)
			if strings.Contains(res.Text, "SSHMCP") {
				t.Errorf("pid marker leaked:\n%s", res.Text)
			}
		})
	}
}

// The control: a command that finishes normally is not touched and its pid
// marker never reaches the output.
func TestPidMarkerStripped(t *testing.T) {
	e := newEnv(t, sshtest.WithIgnoreSignals())
	res := e.do(core.RunRequest{Cmds: cmds("echo out; echo err >&2")})
	wantStatus(t, res, "ok")
	notContains(t, res.Text, "SSHMCP", "\x1e")
	contains(t, res.Text, "out", "err")
}

func mkdirAged(t *testing.T, path string, age time.Duration, files ...string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(path, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-age)
	ents, _ := os.ReadDir(path)
	for _, e := range ents {
		if e.Name() == "fresh.out" {
			continue
		}
		_ = os.Chtimes(filepath.Join(path, e.Name()), old, old)
	}
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteStaleDirsSweptOncePerSession(t *testing.T) {
	e := newEnv(t)
	base := t.TempDir()
	e.run.Jobs().RemoteBase = base
	mkdirAged(t, filepath.Join(base, "ssh-mcp-stale1"), 30*time.Hour, "a.out")
	// Old directory, but a job inside is still writing: not stale.
	mkdirAged(t, filepath.Join(base, "ssh-mcp-busy"), 30*time.Hour, "a.out", "fresh.out")
	mkdirAged(t, filepath.Join(base, "ssh-mcp-recent"), time.Hour, "a.out")
	mkdirAged(t, filepath.Join(base, "unrelated"), 30*time.Hour, "a.out")

	id := startJob(t, e, "echo hi")
	rt := filepath.Join(base, "ssh-mcp-"+e.sess.ID)
	if exists(filepath.Join(base, "ssh-mcp-stale1")) {
		t.Error("stale dir must be removed on the first job")
	}
	for _, keep := range []string{"ssh-mcp-busy", "ssh-mcp-recent", "unrelated"} {
		if !exists(filepath.Join(base, keep)) {
			t.Errorf("%s must be kept", keep)
		}
	}
	if !exists(rt + "/jobs") {
		t.Error("own dir missing")
	}
	if _, err := e.run.Jobs().Wait(ctxT(t), id, 10*time.Second); err != nil {
		t.Fatal(err)
	}

	// Only the first job of a session sweeps.
	mkdirAged(t, filepath.Join(base, "ssh-mcp-stale2"), 30*time.Hour, "a.out")
	startJob(t, e, "echo again")
	if !exists(filepath.Join(base, "ssh-mcp-stale2")) {
		t.Error("second job of the session must not sweep again")
	}
}
