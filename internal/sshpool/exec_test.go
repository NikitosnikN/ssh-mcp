package sshpool

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func TestExecOutputAndExit(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	tg := targetFor(t, srv)

	tests := []struct {
		name, cmd   string
		out, errOut string
		exit        int
	}{
		{"stdout", "printf hello", "hello", "", 0},
		{"stderr", "printf oops >&2", "", "oops", 0},
		{"both", "printf a; printf b >&2", "a", "b", 0},
		{"exit code", "exit 7", "", "", 7},
		{"failing command", "printf x; false", "x", "", 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, res := run(t, p, tg, tc.cmd)
			if out != tc.out || errOut != tc.errOut || res.Exit != tc.exit {
				t.Fatalf("got out=%q err=%q exit=%d; want out=%q err=%q exit=%d", out, errOut, res.Exit, tc.out, tc.errOut, tc.exit)
			}
			if res.Reconnected {
				t.Fatal("unexpected Reconnected")
			}
			if res.Duration <= 0 {
				t.Fatal("Duration not set")
			}
		})
	}
	if n := srv.ConnCount(); n != 1 {
		t.Fatalf("sequential commands used %d connections, want 1", n)
	}
	if s := stats(p); s.Conns != 1 || s.OpenChannels != 0 || s.Alias != "test" {
		t.Fatalf("stats = %+v", s)
	}
}

func TestExecStdin(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	tg := targetFor(t, srv)

	var so safeBuf
	res, err := p.Exec(ctxT(t), tg, ExecRequest{Cmd: "cat", Stdin: strings.NewReader("piped data\n"), Stdout: &so})
	if err != nil || res.Exit != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if so.String() != "piped data\n" {
		t.Fatalf("stdout = %q", so.String())
	}
}

func TestExecNilWriters(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	_, _, res := run(t, p, targetFor(t, srv), "printf ignored; exit 3")
	if res.Exit != 3 {
		t.Fatalf("exit = %d", res.Exit)
	}
}

func TestExecCancelKillsRemote(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{KillGrace: time.Second})
	tg := targetFor(t, srv)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type out struct {
		res ExecResult
		err error
	}
	ch := make(chan out, 1)
	go func() {
		res, err := p.Exec(ctx, tg, ExecRequest{Cmd: "echo started; sleep 60"})
		ch <- out{res, err}
	}()
	eventually(t, 5*time.Second, "command running", func() bool { return srv.RunningExecs() == 1 })
	cancel()
	select {
	case o := <-ch:
		if !errors.Is(o.err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", o.err)
		}
		if o.res.Exit != -1 {
			t.Fatalf("exit = %d, want -1", o.res.Exit)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Exec did not return after cancel")
	}
	eventually(t, 5*time.Second, "remote process gone", func() bool { return srv.RunningExecs() == 0 })
	if s := stats(p); s.OpenChannels != 0 {
		t.Fatalf("channel slot leaked: %+v", s)
	}
	// The connection stays usable.
	if out, _, res := run(t, p, tg, "printf ok"); out != "ok" || res.Exit != 0 {
		t.Fatalf("follow-up: %q %+v", out, res)
	}
	if srv.ConnCount() != 1 {
		t.Fatalf("conns = %d, want 1", srv.ConnCount())
	}
}

func TestExecCancelSendsTerm(t *testing.T) {
	got := make(chan string, 4)
	srv := sshtest.New(t, sshtest.WithHandler(func(e sshtest.Exec) int {
		select {
		case s := <-e.Signals:
			got <- s
			e.SetExitSignal(s)
		case <-time.After(10 * time.Second):
		}
		return 0
	}))
	p := newPool(t, Options{KillGrace: 5 * time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	res, err := p.Exec(ctx, targetFor(t, srv), ExecRequest{Cmd: "wait-for-term"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	select {
	case s := <-got:
		if s != "TERM" {
			t.Fatalf("signal = %q, want TERM", s)
		}
	default:
		t.Fatal("handler never saw a signal")
	}
	if res.Exit != -1 || res.Signal != "TERM" {
		t.Fatalf("res = %+v", res)
	}
}

func TestExecPreCancelled(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.Exec(ctx, targetFor(t, srv), ExecRequest{Cmd: "true"})
	if err == nil {
		t.Fatal("expected error")
	}
}
