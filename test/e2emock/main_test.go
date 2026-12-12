// Package e2emock drives the real ssh-mcp binary (server, CLI and an MCP
// client) against the in-process SSH emulator of internal/sshtest, so the
// whole stack is exercised without Docker. Run it with `make e2e-mock` (it is
// skipped by `go test -short`).
package e2emock

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

const alias = "mock"

var bin string // the ssh-mcp binary built by TestMain

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		fmt.Println("e2emock: skipped in -short mode")
		os.Exit(0)
	}
	dir, err := os.MkdirTemp("", "ssh-mcp-e2emock-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	bin = filepath.Join(dir, "ssh-mcp")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/ssh-mcp")
	cmd.Dir = filepath.Join("..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "go build: %v\n%s", err, out)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// harness is one emulated host plus a running `ssh-mcp serve`.
type harness struct {
	t     *testing.T
	srv   *sshtest.Server
	dir   string // private temp dir: HOME, config, storage, local files
	local string // local_roots for agents
	url   string
	log   *bytes.Buffer
}

// start launches the emulator and the server; extra is appended to the
// config YAML (top-level sections).
func start(t *testing.T, extra string) *harness {
	t.Helper()
	srv := sshtest.New(t, sshtest.WithSFTP(), sshtest.WithPortForward())
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, srv: srv, dir: dir, local: filepath.Join(dir, "work"), log: &bytes.Buffer{}}
	for _, d := range []string{"home", "storage", "work"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	addr := freeAddr(t)
	h.url = "http://" + addr
	ch := srv.ConfigHost()
	cfg := fmt.Sprintf(`defaults:
  command_timeout: 20s
  connect_timeout: 5s
  keepalive: 1s
  storage: {dir: %s}
hosts:
  %s:
    address: %s
    port: %d
    user: %s
    identity: %s
    known_hosts: %s
http:
  listen: %s
audit:
  file: %s
transfer:
  local_roots: [%s]
%s`, filepath.Join(dir, "storage"), alias, ch.Address, ch.Port, ch.User, ch.Identity, ch.KnownHosts,
		addr, filepath.Join(dir, "audit.jsonl"), h.local, extra)
	if err := os.WriteFile(h.cfgPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin, "serve", "--config", h.cfgPath())
	cmd.Env = h.env()
	cmd.Stdout, cmd.Stderr = h.log, h.log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if t.Failed() {
			t.Logf("server log:\n%s", h.log.String())
		}
	})
	waitFor(t, "server listening", func() bool {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	})
	return h
}

func (h *harness) cfgPath() string { return filepath.Join(h.dir, "config.yaml") }

// env isolates HOME so nothing touches the developer's real files.
func (h *harness) env() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + filepath.Join(h.dir, "home"),
		"SSH_MCP_CONFIG=" + h.cfgPath(),
		"SSH_MCP_URL=" + h.url,
		"SSH_MCP_NO_AUTOSTART=1",
	}
}

type result struct {
	code           int
	stdout, stderr string
}

// cli runs the binary as a client and checks its exit code.
func (h *harness) cli(want int, args ...string) result {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = h.env()
	cmd.Dir = h.dir
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	r := result{stdout: so.String(), stderr: se.String()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		r.code = ee.ExitCode()
	case err != nil:
		h.t.Fatalf("exec: %v", err)
	}
	if r.code != want {
		h.t.Fatalf("ssh-mcp %v: exit %d, want %d\nstdout:\n%s\nstderr:\n%s", args, r.code, want, r.stdout, r.stderr)
	}
	return r
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func contains(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Errorf("output lacks %q:\n%s", sub, s)
		}
	}
}

// echoServer answers each line with "echo:" + line.
func echoServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					_, _ = io.WriteString(c, "echo:"+line)
				}
			}()
		}
	}()
	return l.Addr().String()
}

// talk sends one line through addr and returns the answer ("" on failure).
func talk(addr, msg string) string {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return ""
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, msg+"\n"); err != nil {
		return ""
	}
	line, _ := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line)
}
