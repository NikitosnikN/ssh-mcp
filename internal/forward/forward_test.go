package forward

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTunnel dials and listens on the local network; the SSH connection is
// simulated by a "dead" channel that tests can close (drop) and by an error
// that makes Watch/Listen fail (host unreachable).
type fakeTunnel struct {
	mu        sync.Mutex
	dead      chan struct{}
	err       error
	watches   int
	listens   []string
	listeners []net.Listener
}

func newFake() *fakeTunnel { return &fakeTunnel{dead: make(chan struct{})} }

func (f *fakeTunnel) Watch(ctx context.Context) (<-chan struct{}, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.watches++
	if f.err != nil {
		return nil, f.err
	}
	return f.dead, nil
}

func (f *fakeTunnel) Dial(ctx context.Context, addr string) (net.Conn, error) {
	f.mu.Lock()
	err := f.err
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

func (f *fakeTunnel) Listen(ctx context.Context, addr string) (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listens = append(f.listens, addr)
	if f.err != nil {
		return nil, f.err
	}
	l, err := net.Listen("tcp", addr)
	if err == nil {
		f.listeners = append(f.listeners, l)
	}
	return l, err
}

// drop simulates a lost SSH connection; fail makes reconnects fail with err.
func (f *fakeTunnel) drop(fail error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = fail
	close(f.dead)
	f.dead = make(chan struct{})
	for _, l := range f.listeners {
		_ = l.Close()
	}
	f.listeners = nil
}

func (f *fakeTunnel) heal() {
	f.mu.Lock()
	f.err = nil
	f.mu.Unlock()
}

func echo(t *testing.T) string {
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
				line, _ := bufio.NewReader(c).ReadString('\n')
				_, _ = io.WriteString(c, "echo:"+line)
			}()
		}
	}()
	return l.Addr().String()
}

func talk(t *testing.T, addr, msg string) (string, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, msg+"\n"); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line), err
}

func newManager(t *testing.T) *Manager {
	t.Helper()
	m := &Manager{MinBackoff: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond, DialTimeout: 2 * time.Second}
	t.Cleanup(m.Shutdown)
	return m
}

func eventually(t *testing.T, msg string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", msg)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestLocalForwardRoundTripAndCounters(t *testing.T) {
	m := newManager(t)
	ft := newFake()
	target := echo(t)
	in, err := m.Open(ctx(t), Spec{Host: "prod", Kind: Local, Bind: "127.0.0.1:0", Target: target, Tunnel: ft, Probe: true})
	if err != nil {
		t.Fatal(err)
	}
	if in.ID != "f1" || in.State != StateUp || in.Probe != "target ok" {
		t.Fatalf("info = %+v", in)
	}
	for i := 0; i < 3; i++ {
		if got, err := talk(t, in.Bind, "hi"); err != nil || got != "echo:hi" {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	f, _ := m.Get("", in.ID)
	eventually(t, "connections finish", func() bool { return f.Info().Active == 0 })
	got := f.Info()
	if got.Total != 3 || got.Sent != 9 || got.Received != 24 {
		t.Fatalf("counters = %+v", got)
	}
}

func TestLocalForwardReconnects(t *testing.T) {
	m := newManager(t)
	ft := newFake()
	var mu sync.Mutex
	var states []string
	in, err := m.Open(ctx(t), Spec{Kind: Local, Bind: "127.0.0.1:0", Target: echo(t), Tunnel: ft,
		OnState: func(i Info) { mu.Lock(); states = append(states, i.State); mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := m.Get("", in.ID)

	ft.drop(errors.New("connection refused"))
	eventually(t, "reconnecting with attempts", func() bool {
		i := f.Info()
		return i.State == StateReconnecting && i.Attempt >= 2 && i.Error == "connection refused"
	})
	if _, err := talk(t, in.Bind, "x"); err == nil {
		t.Fatal("a connection must fail while the host is down")
	}
	if f.Info().Failed == 0 || f.Info().LastErr == "" {
		t.Fatalf("failed connection not recorded: %+v", f.Info())
	}
	ft.heal()
	eventually(t, "up again", func() bool { return f.Info().State == StateUp })
	if got, err := talk(t, in.Bind, "back"); err != nil || got != "echo:back" {
		t.Fatalf("after reconnect: %q %v", got, err)
	}
	if i := f.Info(); i.Reconnects != 1 || i.Bind != in.Bind {
		t.Fatalf("info = %+v", i)
	}
	mu.Lock()
	defer mu.Unlock()
	if states[0] != StateUp || states[len(states)-1] != StateUp {
		t.Fatalf("states = %v", states)
	}
}

func TestPermanentErrorFails(t *testing.T) {
	m := newManager(t)
	ft := newFake()
	perm := errors.New("host key mismatch")
	in, err := m.Open(ctx(t), Spec{Kind: Local, Bind: "127.0.0.1:0", Target: "127.0.0.1:1", Tunnel: ft,
		Permanent: func(e error) bool { return e == perm }})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := m.Get("", in.ID)
	ft.drop(perm)
	eventually(t, "failed", func() bool { return f.Info().State == StateFailed })
	if _, err := net.DialTimeout("tcp", in.Bind, time.Second); err == nil {
		t.Fatal("listener of a failed forward must be closed")
	}
	if l := m.List(""); len(l) != 1 || l[0].State != StateFailed {
		t.Fatalf("failed forward must stay listed: %+v", l)
	}
}

func TestOpenFailsFast(t *testing.T) {
	m := newManager(t)
	ft := newFake()
	ft.err = errors.New("no route to host")
	if _, err := m.Open(ctx(t), Spec{Kind: Local, Bind: "127.0.0.1:0", Target: "x:1", Tunnel: ft}); err == nil || err.Error() != "no route to host" {
		t.Fatalf("err = %v", err)
	}
	if len(m.List("")) != 0 {
		t.Fatal("a forward that never connected must not be kept")
	}
}

func TestLocalPortFallback(t *testing.T) {
	m := newManager(t)
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	if _, err := m.Open(ctx(t), Spec{Kind: Local, Bind: busy.Addr().String(), Target: "x:1", Tunnel: newFake()}); err == nil {
		t.Fatal("busy port without fallback must fail")
	}
	in, err := m.Open(ctx(t), Spec{Kind: Local, Bind: busy.Addr().String(), Fallback: true, Target: "x:1", Tunnel: newFake()})
	if err != nil {
		t.Fatal(err)
	}
	if in.Bind == busy.Addr().String() || !strings.HasPrefix(in.Bind, "127.0.0.1:") {
		t.Fatalf("bind = %s", in.Bind)
	}
}

func TestRemoteForwardRelistensOnSamePort(t *testing.T) {
	m := newManager(t)
	ft := newFake()
	target := echo(t)
	in, err := m.Open(ctx(t), Spec{Host: "prod", Kind: Remote, Bind: "127.0.0.1:0", Target: target, Tunnel: ft})
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(in.Bind, ":0") {
		t.Fatalf("port not pinned: %s", in.Bind)
	}
	if got, err := talk(t, in.Bind, "r"); err != nil || got != "echo:r" {
		t.Fatalf("got %q %v", got, err)
	}
	f, _ := m.Get("", in.ID)
	ft.drop(errors.New("lost"))
	eventually(t, "reconnecting", func() bool { return f.Info().State == StateReconnecting })
	ft.heal()
	eventually(t, "up", func() bool { return f.Info().State == StateUp && f.Info().Reconnects == 1 })
	ft.mu.Lock()
	last := ft.listens[len(ft.listens)-1]
	ft.mu.Unlock()
	if last != in.Bind {
		t.Fatalf("relisten on %s, want %s", last, in.Bind)
	}
	if got, err := talk(t, in.Bind, "again"); err != nil || got != "echo:again" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestNamespacesAndClose(t *testing.T) {
	m := newManager(t)
	a, _ := m.Open(ctx(t), Spec{Namespace: "a", Host: "h1", Kind: Local, Bind: "127.0.0.1:0", Target: "x:1", Tunnel: newFake()})
	b, _ := m.Open(ctx(t), Spec{Namespace: "b", Host: "h2", Kind: Local, Bind: "127.0.0.1:0", Target: "x:1", Tunnel: newFake()})
	if l := m.List("a"); len(l) != 1 || l[0].ID != a.ID {
		t.Fatalf("list a = %+v", l)
	}
	if _, err := m.Close("a", b.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign close: %v", err)
	}
	out, err := m.Close("b", b.ID)
	if err != nil || out.State != StateClosed {
		t.Fatalf("close: %+v %v", out, err)
	}
	if _, err := net.DialTimeout("tcp", b.Bind, time.Second); err == nil {
		t.Fatal("closed forward still listening")
	}
	closed := m.CloseWhere(func(i Info) bool { return i.Host == "h1" })
	if len(closed) != 1 || len(m.List("a")) != 0 {
		t.Fatalf("CloseWhere = %+v", closed)
	}
}

func TestCloseCutsActiveConnections(t *testing.T) {
	m := newManager(t)
	// A target that never answers keeps the connection open.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	in, _ := m.Open(ctx(t), Spec{Kind: Local, Bind: "127.0.0.1:0", Target: l.Addr().String(), Tunnel: newFake()})
	c, err := net.Dial("tcp", in.Bind)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f, _ := m.Get("", in.ID)
	eventually(t, "active", func() bool { return f.Info().Active == 1 })
	done := make(chan struct{})
	go func() { _, _ = m.Close("", in.ID); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hangs on an active connection")
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("client connection still open")
	}
}

func TestShutdownRejectsOpen(t *testing.T) {
	m := newManager(t)
	m.Shutdown()
	if _, err := m.Open(ctx(t), Spec{Kind: Local, Bind: "127.0.0.1:0", Target: "x:1", Tunnel: newFake()}); err == nil {
		t.Fatal("want error")
	}
}

func TestBackoff(t *testing.T) {
	m := &Manager{MinBackoff: time.Second, MaxBackoff: 30 * time.Second}
	m.init()
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30}
	for i, w := range want {
		if got := m.backoff(i + 1); got != w*time.Second {
			t.Errorf("backoff(%d) = %v, want %v", i+1, got, w*time.Second)
		}
	}
}

func TestRetryKeepsForwardWhenHostDown(t *testing.T) {
	m := newManager(t)
	ft := newFake()
	ft.err = errors.New("host down")
	in, err := m.Open(ctx(t), Spec{Kind: Remote, Bind: "127.0.0.1:0", Target: echo(t), Tunnel: ft, Retry: true})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := m.Get("", in.ID)
	eventually(t, "retrying", func() bool { return f.Info().Attempt >= 1 && f.Info().State == StateReconnecting })
	ft.heal()
	eventually(t, "up", func() bool { return f.Info().State == StateUp })
	if got, err := talk(t, f.Info().Bind, "late"); err != nil || got != "echo:late" {
		t.Fatalf("got %q %v", got, err)
	}
	if f.Info().Reconnects != 0 {
		t.Fatal("the first connection is not a reconnect")
	}
}
