package sshpool

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

// safeBuf is a goroutine-safe bytes.Buffer.
type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// targetFor resolves a Target for srv through the real Resolver code path.
func targetFor(t *testing.T, srv *sshtest.Server) *Target {
	t.Helper()
	tg, err := Resolver{}.Resolve("test", srv.ConfigHost())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return tg
}

// newPool returns a pool with fast timings that is closed on cleanup.
func newPool(t *testing.T, o Options) *Pool {
	t.Helper()
	if o.KeepAlive == 0 {
		o.KeepAlive = -1
	}
	if o.ConnectTimeout == 0 {
		o.ConnectTimeout = 5 * time.Second
	}
	if o.KillGrace == 0 {
		o.KillGrace = 300 * time.Millisecond
	}
	if o.RetryBackoff == 0 {
		o.RetryBackoff = 10 * time.Millisecond
	}
	p := New(o)
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func ctxT(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// run executes cmd and returns stdout, stderr, result.
func run(t *testing.T, p *Pool, tg *Target, cmd string) (string, string, ExecResult) {
	t.Helper()
	var so, se safeBuf
	res, err := p.Exec(ctxT(t), tg, ExecRequest{Cmd: cmd, Stdout: &so, Stderr: &se})
	if err != nil {
		t.Fatalf("Exec(%q): %v", cmd, err)
	}
	return so.String(), se.String(), res
}

// eventually polls cond until it holds or the deadline passes.
func eventually(t *testing.T, d time.Duration, msg string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", msg)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func stats(p *Pool) ConnStats {
	s := p.Stats()
	if len(s) == 0 {
		return ConnStats{}
	}
	return s[0]
}
