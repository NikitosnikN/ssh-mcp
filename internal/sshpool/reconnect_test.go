package sshpool

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func TestReconnectAfterDrop(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	tg := targetFor(t, srv)

	if _, _, res := run(t, p, tg, "true"); res.Reconnected {
		t.Fatal("first call must not report Reconnected")
	}
	srv.DropConnections()
	eventually(t, 5*time.Second, "pool notices the drop", func() bool { return stats(p).Conns == 0 })

	out, _, res := run(t, p, tg, "printf again")
	if out != "again" || res.Exit != 0 {
		t.Fatalf("out=%q res=%+v", out, res)
	}
	if !res.Reconnected {
		t.Fatal("expected Reconnected=true")
	}
	if srv.ConnCount() != 2 {
		t.Fatalf("connections = %d, want 2", srv.ConnCount())
	}
	if s := stats(p); s.Reconnects != 1 || s.Conns != 1 {
		t.Fatalf("stats = %+v", s)
	}
	if _, _, res := run(t, p, tg, "true"); res.Reconnected {
		t.Fatal("Reconnected must only be reported once")
	}
}

// Dropping right before Exec races with the pool noticing; either way the
// command must succeed on a fresh connection.
func TestReconnectImmediatelyAfterDrop(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	tg := targetFor(t, srv)
	run(t, p, tg, "true")
	srv.DropConnections()
	out, _, res := run(t, p, tg, "printf ok")
	if out != "ok" || res.Exit != 0 || !res.Reconnected {
		t.Fatalf("out=%q res=%+v", out, res)
	}
}

func TestDropDuringCommandReportsConnectionLost(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	tg := targetFor(t, srv)

	errc := make(chan error, 1)
	go func() {
		_, err := p.Exec(context.Background(), tg, ExecRequest{Cmd: "sleep 60"})
		errc <- err
	}()
	eventually(t, 5*time.Second, "command running", func() bool { return srv.RunningExecs() == 1 })
	srv.DropConnections()
	select {
	case err := <-errc:
		if !errors.Is(err, ErrConnectionLost) {
			t.Fatalf("err = %v, want ErrConnectionLost", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Exec did not return after the connection dropped")
	}
	out, _, res := run(t, p, tg, "printf back")
	if out != "back" || !res.Reconnected {
		t.Fatalf("out=%q res=%+v", out, res)
	}
}

func TestKeepaliveSent(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{KeepAlive: 50 * time.Millisecond})
	run(t, p, targetFor(t, srv), "true")
	eventually(t, 5*time.Second, "keepalives arrive", func() bool { return srv.KeepaliveCount() >= 3 })
	if stats(p).Conns != 1 {
		t.Fatalf("healthy connection was dropped: %+v", stats(p))
	}
}

func TestKeepaliveDetectsDeadConnection(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{KeepAlive: 50 * time.Millisecond})
	tg := targetFor(t, srv)
	run(t, p, tg, "true")

	srv.PauseKeepalive(true)
	eventually(t, 5*time.Second, "connection marked dead", func() bool { return stats(p).Conns == 0 })
	eventually(t, 5*time.Second, "server sees the client close", func() bool { return srv.ActiveConns() == 0 })
	srv.PauseKeepalive(false)

	out, _, res := run(t, p, tg, "printf alive")
	if out != "alive" || !res.Reconnected {
		t.Fatalf("out=%q res=%+v", out, res)
	}
}

func TestKeepaliveDisabled(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{KeepAlive: -1})
	run(t, p, targetFor(t, srv), "true")
	time.Sleep(150 * time.Millisecond)
	if n := srv.KeepaliveCount(); n != 0 {
		t.Fatalf("keepalives = %d, want 0", n)
	}
}

func TestDialRetryThenFailure(t *testing.T) {
	srv := sshtest.New(t)
	tg := targetFor(t, srv)
	srv.RefuseConnections(true)
	p := newPool(t, Options{DialAttempts: 2, RetryBackoff: 10 * time.Millisecond})
	_, err := p.Exec(ctxT(t), tg, ExecRequest{Cmd: "true"})
	if err == nil {
		t.Fatal("expected a connection error")
	}
	srv.RefuseConnections(false)
	if out, _, _ := run(t, p, tg, "printf up"); out != "up" {
		t.Fatalf("out = %q", out)
	}
}

func TestConnectTimeout(t *testing.T) {
	srv := sshtest.New(t, sshtest.WithLatency(0))
	tg := targetFor(t, srv)
	p := newPool(t, Options{
		ConnectTimeout: 100 * time.Millisecond,
		DialAttempts:   1,
		Dial: func(ctx context.Context, network, addr string) (_ net.Conn, err error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	start := time.Now()
	_, err := p.Exec(ctxT(t), tg, ExecRequest{Cmd: "true"})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("connect timeout not honoured")
	}
}
