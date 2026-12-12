package sshpool

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

// echoServer accepts connections on 127.0.0.1 and echoes one line back with
// a prefix.
func echoServer(t *testing.T, prefix string) string {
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
				_, _ = io.WriteString(c, prefix+line)
			}()
		}
	}()
	return l.Addr().String()
}

func roundTrip(t *testing.T, c net.Conn, msg string) string {
	t.Helper()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, msg+"\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return strings.TrimSpace(line)
}

func TestDialThroughHost(t *testing.T) {
	srv := sshtest.New(t, sshtest.WithPortForward())
	p := newPool(t, Options{})
	tg := targetFor(t, srv)
	addr := echoServer(t, "echo:")

	c, err := p.Dial(ctxT(t), tg, addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if got := roundTrip(t, c, "hi"); got != "echo:hi" {
		t.Fatalf("got %q", got)
	}
	if srv.ForwardCount() != 1 {
		t.Fatalf("forwards = %d", srv.ForwardCount())
	}
	// A forward channel does not hold a command slot.
	if s := stats(p); s.OpenChannels != 0 || s.Conns != 1 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestDialRefusedTargetKeepsConnection(t *testing.T) {
	srv := sshtest.New(t, sshtest.WithPortForward())
	p := newPool(t, Options{})
	tg := targetFor(t, srv)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	_ = l.Close()

	if _, err := p.Dial(ctxT(t), tg, dead); err == nil || !strings.Contains(err.Error(), dead) {
		t.Fatalf("err = %v", err)
	}
	if srv.ConnCount() != 1 || stats(p).Conns != 1 {
		t.Fatalf("a refused target must not drop the SSH connection (conns=%d)", srv.ConnCount())
	}
}

func TestDialForwardingDisabled(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	if _, err := p.Dial(ctxT(t), targetFor(t, srv), "127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("err = %v", err)
	}
}

func TestWatchReportsDrop(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	tg := targetFor(t, srv)
	dead, err := p.Watch(ctxT(t), tg)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-dead:
		t.Fatal("dead before drop")
	default:
	}
	srv.DropConnections()
	select {
	case <-dead:
	case <-time.After(5 * time.Second):
		t.Fatal("watch did not report the drop")
	}
	// The next Watch reconnects.
	if _, err := p.Watch(ctxT(t), tg); err != nil {
		t.Fatalf("rewatch: %v", err)
	}
	if srv.ConnCount() != 2 {
		t.Fatalf("conns = %d", srv.ConnCount())
	}
}

func TestWatchUnreachable(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{DialAttempts: 1})
	tg := targetFor(t, srv)
	srv.RefuseConnections(true)
	if _, err := p.Watch(ctxT(t), tg); err == nil {
		t.Fatal("want error")
	}
}

func TestListenOnHost(t *testing.T) {
	srv := sshtest.New(t, sshtest.WithPortForward())
	p := newPool(t, Options{})
	tg := targetFor(t, srv)
	l, err := p.Listen(ctxT(t), tg, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadString('\n')
		_, _ = io.WriteString(c, "remote:"+line)
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("dial remote listener: %v", err)
	}
	if got := roundTrip(t, c, "x"); got != "remote:x" {
		t.Fatalf("got %q", got)
	}

	// Accept fails once the connection is gone.
	errc := make(chan error, 1)
	go func() { _, err := l.Accept(); errc <- err }()
	srv.DropConnections()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("Accept returned nil error after drop")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not fail after the connection dropped")
	}
}

func TestListenRefused(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	if _, err := p.Listen(ctxT(t), targetFor(t, srv), "127.0.0.1:0"); err == nil {
		t.Fatal("want error with forwarding disabled")
	}
}

func TestForwardAfterClose(t *testing.T) {
	srv := sshtest.New(t)
	p := newPool(t, Options{})
	tg := targetFor(t, srv)
	_ = p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := p.Watch(ctx, tg); err != ErrClosed {
		t.Fatalf("err = %v", err)
	}
}
