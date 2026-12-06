package sshpool

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func TestSFTPReadWrite(t *testing.T) {
	srv := sshtest.New(t, sshtest.WithSFTP())
	p := newPool(t, Options{})
	tg := targetFor(t, srv)

	cl, err := p.SFTP(ctxT(t), tg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(srv.Root(), "hello.txt")
	f, err := cl.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("over sftp")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "over sftp" {
		t.Fatalf("file = %q", got)
	}

	// Files written by exec are visible through SFTP.
	run(t, p, tg, "printf from-exec > viaexec.txt")
	rf, err := cl.Open(filepath.Join(srv.Root(), "viaexec.txt"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rf)
	_ = rf.Close()
	if string(b) != "from-exec" {
		t.Fatalf("read = %q", b)
	}
}

func TestSFTPClientIsSharedAndHoldsOneChannel(t *testing.T) {
	srv := sshtest.New(t, sshtest.WithSFTP())
	p := newPool(t, Options{})
	tg := targetFor(t, srv)

	a, err := p.SFTP(ctxT(t), tg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.SFTP(ctxT(t), tg)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("expected the cached client")
	}
	if s := stats(p); s.Conns != 1 || s.OpenChannels != 1 {
		t.Fatalf("stats = %+v", s)
	}
	if srv.ConnCount() != 1 {
		t.Fatalf("connections = %d", srv.ConnCount())
	}
	run(t, p, tg, "true") // exec and sftp share the connection
	if srv.ConnCount() != 1 {
		t.Fatalf("connections = %d", srv.ConnCount())
	}
}

func TestSFTPRecreatedAfterDrop(t *testing.T) {
	srv := sshtest.New(t, sshtest.WithSFTP())
	p := newPool(t, Options{})
	tg := targetFor(t, srv)

	old, err := p.SFTP(ctxT(t), tg)
	if err != nil {
		t.Fatal(err)
	}
	srv.DropConnections()
	eventually(t, 5*time.Second, "connection dropped", func() bool { return stats(p).Conns == 0 })
	cl, err := p.SFTP(ctxT(t), tg)
	if err != nil {
		t.Fatal(err)
	}
	if cl == old {
		t.Fatal("stale client returned")
	}
	if _, err := cl.Stat(srv.Root()); err != nil {
		t.Fatal(err)
	}
}

func TestSFTPUnavailable(t *testing.T) {
	srv := sshtest.New(t) // sftp subsystem disabled
	p := newPool(t, Options{})
	if _, err := p.SFTP(ctxT(t), targetFor(t, srv)); err == nil {
		t.Fatal("expected error")
	}
	// The connection must stay healthy and no slot may leak.
	if out, _, _ := run(t, p, targetFor(t, srv), "printf fine"); out != "fine" {
		t.Fatalf("out = %q", out)
	}
	if s := stats(p); s.OpenChannels != 0 || s.Conns != 1 {
		t.Fatalf("stats = %+v", s)
	}
}
