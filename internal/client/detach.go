package client

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// StateDir is where the detached server keeps its log and pid file.
func StateDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "ssh-mcp")
}

// StripDetach removes --detach flags so the re-executed child runs in the
// foreground.
func StripDetach(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		switch a {
		case "--detach", "-detach", "--detach=true", "-detach=true":
			continue
		}
		out = append(out, a)
	}
	return out
}

// DetachOptions describes a background server launch.
type DetachOptions struct {
	Exe      string   // binary to run
	Args     []string // arguments of the foreground `serve` invocation
	URL      string   // base URL polled for /healthz
	StateDir string   // log + pid file location (default StateDir())
	Wait     time.Duration
}

// Detach starts `Exe Args...` in its own session with output going to
// <StateDir>/server.log, writes <StateDir>/server.pid and waits until
// /healthz answers. It returns the child pid.
func Detach(ctx context.Context, opts DetachOptions) (int, error) {
	dir := opts.StateDir
	if dir == "" {
		dir = StateDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	logf, err := os.OpenFile(filepath.Join(dir, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	defer logf.Close()

	cmd := exec.Command(opts.Exe, opts.Args...)
	cmd.Stdin = nil
	cmd.Stdout = logf
	cmd.Stderr = logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start server: %w", err)
	}
	pid := cmd.Process.Pid
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	if err := os.WriteFile(filepath.Join(dir, "server.pid"), []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		return pid, err
	}
	wait := opts.Wait
	if wait == 0 {
		wait = 10 * time.Second
	}
	cl := &Client{BaseURL: opts.URL}
	deadline := time.Now().Add(wait)
	for {
		hctx, cancel := context.WithTimeout(ctx, time.Second)
		err := cl.Healthz(hctx)
		cancel()
		if err == nil {
			return pid, nil
		}
		select {
		case werr := <-exited:
			return pid, fmt.Errorf("server exited during startup (%v); see %s", werr, filepath.Join(dir, "server.log"))
		case <-ctx.Done():
			return pid, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return pid, fmt.Errorf("server did not become healthy within %s; see %s", wait, filepath.Join(dir, "server.log"))
		}
	}
}

// ServeArgsFor builds the args for an autostarted foreground server that
// listens where baseURL points.
func ServeArgsFor(baseURL string) ([]string, error) {
	hp, err := HostPort(baseURL)
	if err != nil {
		return nil, err
	}
	return []string{"serve", "--listen", hp}, nil
}

// ReadPID returns the pid recorded in dir/server.pid (0 if none).
func ReadPID(dir string) int {
	b, err := os.ReadFile(filepath.Join(dir, "server.pid"))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0
	}
	return n
}
