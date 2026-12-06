package sshpool

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func TestExecCancelEscalatesToKill(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{KillGrace: 200 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for srv.RunningExecs() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond) // let bash install the trap
		cancel()
	}()
	res, err := p.Exec(ctx, targetFor(t, srv), ExecRequest{Cmd: "trap '' TERM; sleep 60"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if res.Signal != "KILL" {
		t.Fatalf("signal = %q, want KILL (res=%+v)", res.Signal, res)
	}
	eventually(t, 5*time.Second, "remote process gone", func() bool { return srv.RunningExecs() == 0 })
}

func TestConcurrentExecsWithinChannelLimit(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{MaxChannelsPerConn: 4, MaxConnsPerHost: 3})
	tg := targetFor(t, srv)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run(t, p, tg, "sleep 0.2")
		}()
	}
	wg.Wait()
	if n := srv.ConnCount(); n != 1 {
		t.Fatalf("connections = %d, want 1 (parallel first calls share one dial)", n)
	}
}

// With a channel limit of 2, a server limit of 2 and 3 connections allowed,
// six concurrent commands need all three connections.
func TestConcurrentExecsOpenExtraConnections(t *testing.T) {
	srv := sshtest.New(t, sshtest.WithMaxSessions(2))
	p := newPool(t, Options{MaxChannelsPerConn: 2, MaxConnsPerHost: 3})
	tg := targetFor(t, srv)

	var running, peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var so safeBuf
			res, err := p.Exec(ctxT(t), tg, ExecRequest{Cmd: "sleep 0.3; printf x", Stdout: &so})
			if err != nil || res.Exit != 0 || so.String() != "x" {
				t.Errorf("res=%+v err=%v out=%q", res, err, so.String())
			}
		}()
	}
	go func() {
		for i := 0; i < 100; i++ {
			n := int32(srv.RunningExecs())
			running.Store(n)
			if n > peak.Load() {
				peak.Store(n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	wg.Wait()
	if n := srv.ConnCount(); n != 3 {
		t.Fatalf("connections = %d, want 3", n)
	}
	if srv.ExecCount() != 6 {
		t.Fatalf("exec count = %d", srv.ExecCount())
	}
	if peak.Load() > 6 {
		t.Fatalf("peak = %d", peak.Load())
	}
}

// Beyond MaxConnsPerHost*MaxChannelsPerConn, commands queue instead of failing.
func TestExecQueuesWhenSaturated(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{MaxChannelsPerConn: 1, MaxConnsPerHost: 2})
	tg := targetFor(t, srv)

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run(t, p, tg, "sleep 0.15")
		}()
	}
	wg.Wait()
	if n := srv.ConnCount(); n != 2 {
		t.Fatalf("connections = %d, want 2", n)
	}
	if srv.ExecCount() != 5 {
		t.Fatalf("exec count = %d", srv.ExecCount())
	}
	if s := stats(p); s.OpenChannels != 0 || s.Conns != 2 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestQueuedExecHonoursContext(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{MaxChannelsPerConn: 1, MaxConnsPerHost: 1})
	tg := targetFor(t, srv)

	bg, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = p.Exec(bg, tg, ExecRequest{Cmd: "sleep 60"})
	}()
	eventually(t, 5*time.Second, "first command running", func() bool { return srv.RunningExecs() == 1 })

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := p.Exec(ctx, tg, ExecRequest{Cmd: "true"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	stop()
	<-done
}

// The pool believes it can use 8 channels but the server allows 2: a
// ResourceShortage rejection must be retried, not surfaced.
func TestResourceShortageRetry(t *testing.T) {
	srv := sshtest.New(t, sshtest.WithMaxSessions(2))
	p := newPool(t, Options{MaxChannelsPerConn: 8, MaxConnsPerHost: 3})
	tg := targetFor(t, srv)

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, _, res := run(t, p, tg, "sleep 0.2; printf ok")
			if out != "ok" || res.Exit != 0 {
				t.Errorf("out=%q res=%+v", out, res)
			}
		}()
	}
	wg.Wait()
	if srv.ExecCount() != 5 {
		t.Fatalf("exec count = %d", srv.ExecCount())
	}
	if n := srv.ConnCount(); n < 2 || n > 3 {
		t.Fatalf("connections = %d, want 2..3", n)
	}
}

func TestSeparateConnectionsPerUserAddr(t *testing.T) {
	a := sshtest.New(t)
	b := sshtest.New(t)
	p := newPool(t, Options{})
	run(t, p, targetFor(t, a), "true")
	run(t, p, targetFor(t, b), "true")
	if a.ConnCount() != 1 || b.ConnCount() != 1 {
		t.Fatalf("conns a=%d b=%d", a.ConnCount(), b.ConnCount())
	}
	if len(p.Stats()) != 2 {
		t.Fatalf("stats = %+v", p.Stats())
	}
}

func TestClose(t *testing.T) {
	srv := sshtest.New(t)
	p := New(Options{KeepAlive: -1})
	tg := targetFor(t, srv)
	run(t, p, tg, "true")

	// A running command fails when the pool closes.
	errc := make(chan error, 1)
	go func() {
		_, err := p.Exec(context.Background(), tg, ExecRequest{Cmd: "sleep 60"})
		errc <- err
	}()
	eventually(t, 5*time.Second, "command running", func() bool { return srv.RunningExecs() == 1 })
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("expected an error from the interrupted command")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("running command not interrupted by Close")
	}
	eventually(t, 5*time.Second, "server connections closed", func() bool { return srv.ActiveConns() == 0 })

	if _, err := p.Exec(context.Background(), tg, ExecRequest{Cmd: "true"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("Exec after Close: %v", err)
	}
	if _, err := p.SFTP(context.Background(), tg); !errors.Is(err, ErrClosed) {
		t.Fatalf("SFTP after Close: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
