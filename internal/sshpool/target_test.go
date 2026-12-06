package sshpool

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestResolveExplicitHost(t *testing.T) {
	srv := sshtest.New(t)
	tg, err := Resolver{}.Resolve("web", srv.ConfigHost())
	if err != nil {
		t.Fatal(err)
	}
	if tg.Addr != srv.Addr() || tg.User != srv.User() || tg.Alias != "web" || tg.Jump != nil {
		t.Fatalf("target = %+v", tg)
	}
	if tg.KnownHosts != srv.KnownHostsFile() || len(tg.Auth) != 1 || tg.HostKeyCallback == nil {
		t.Fatalf("target = %+v", tg)
	}
	p := newPool(t, Options{})
	if out, _, _ := run(t, p, tg, "printf ok"); out != "ok" {
		t.Fatalf("out = %q", out)
	}
}

func TestResolveFromSSHConfig(t *testing.T) {
	srv := sshtest.New(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	writeFile(t, cfg, fmt.Sprintf(`
Host prod
    HostName %s
    Port %d
    User %s
    IdentityFile %s
`, srv.Host(), srv.Port(), srv.User(), srv.ClientKeyFile()))

	r := Resolver{SSHConfigPath: cfg, DefaultKnownHosts: srv.KnownHostsFile()}
	// Alias lookup (no address) and an explicit ssh_config name both work.
	for name, h := range map[string]config.Host{
		"prod":  {},
		"other": {SSHConfig: "prod"},
	} {
		tg, err := r.Resolve(name, h)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if tg.Addr != srv.Addr() || tg.User != srv.User() {
			t.Fatalf("%s: target = %+v", name, tg)
		}
		p := newPool(t, Options{})
		if out, _, res := run(t, p, tg, "printf ok"); out != "ok" || res.Exit != 0 {
			t.Fatalf("%s: out=%q res=%+v", name, out, res)
		}
	}

	t.Run("explicit fields override ssh_config", func(t *testing.T) {
		tg, err := r.Resolve("prod", config.Host{Port: 2222, User: "bob"})
		if err != nil {
			t.Fatal(err)
		}
		if tg.Addr != net.JoinHostPort(srv.Host(), "2222") || tg.User != "bob" {
			t.Fatalf("target = %+v", tg)
		}
	})
	t.Run("default port", func(t *testing.T) {
		tg, err := r.Resolve("nowhere", config.Host{Address: "example.invalid", User: "u", Identity: srv.ClientKeyFile()})
		if err != nil {
			t.Fatal(err)
		}
		if tg.Addr != "example.invalid:22" {
			t.Fatalf("addr = %q", tg.Addr)
		}
	})
}

func TestResolvePackageLevelUsesHome(t *testing.T) {
	srv := sshtest.New(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(home, ".ssh", "config"), fmt.Sprintf("Host box\n  HostName %s\n  Port %d\n  User %s\n  IdentityFile ~/.ssh/id\n",
		srv.Host(), srv.Port(), srv.User()))
	key, _ := os.ReadFile(srv.ClientKeyFile())
	writeFile(t, filepath.Join(home, ".ssh", "id"), string(key))
	kh, _ := os.ReadFile(srv.KnownHostsFile())
	writeFile(t, filepath.Join(home, ".ssh", "known_hosts"), string(kh))

	tg, err := Resolve("box", config.Host{})
	if err != nil {
		t.Fatal(err)
	}
	p := newPool(t, Options{})
	if out, _, _ := run(t, p, tg, "printf ok"); out != "ok" {
		t.Fatalf("out = %q", out)
	}
}

func TestResolveAuthErrors(t *testing.T) {
	srv := sshtest.New(t)
	dir := t.TempDir()
	r := Resolver{DefaultKnownHosts: srv.KnownHostsFile()}

	t.Run("no auth available", func(t *testing.T) {
		_, err := r.Resolve("h", config.Host{Address: "x", User: "u", Identity: filepath.Join(dir, "missing")})
		if err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("garbage key", func(t *testing.T) {
		bad := filepath.Join(dir, "bad")
		writeFile(t, bad, "not a key")
		if _, err := r.Resolve("h", config.Host{Address: "x", User: "u", Identity: bad}); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("no known_hosts", func(t *testing.T) {
		_, err := Resolver{}.Resolve("h", config.Host{Address: "x", User: "u", Identity: srv.ClientKeyFile()})
		if err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("no address", func(t *testing.T) {
		if _, err := r.Resolve("", config.Host{}); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestAuthViaAgent(t *testing.T) {
	srv := sshtest.New(t)
	sock, err := os.MkdirTemp("/tmp", "agt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sock) })
	path := filepath.Join(sock, "a")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	keyring := agent.NewKeyring()
	priv, err := ssh.ParseRawPrivateKey(mustRead(t, srv.ClientKeyFile()))
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(keyring, c); _ = c.Close() }()
		}
	}()
	t.Cleanup(CloseAgents)

	// No identity file at all: the agent is the only credential.
	h := srv.ConfigHost()
	h.Identity = ""
	tg, err := Resolver{AuthSock: path}.Resolve("viaagent", h)
	if err != nil {
		t.Fatal(err)
	}
	p := newPool(t, Options{})
	if out, _, _ := run(t, p, tg, "printf agent"); out != "agent" {
		t.Fatalf("out = %q", out)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestResolveProxyJump(t *testing.T) {
	jump := sshtest.New(t, sshtest.WithPortForward())
	dest := sshtest.New(t)
	dir := t.TempDir()
	kh := filepath.Join(dir, "known_hosts")
	writeFile(t, kh, string(mustRead(t, jump.KnownHostsFile()))+string(mustRead(t, dest.KnownHostsFile())))
	cfg := filepath.Join(dir, "config")
	writeFile(t, cfg, fmt.Sprintf("Host bastion\n  HostName %s\n  Port %d\n  User %s\n  IdentityFile %s\n",
		jump.Host(), jump.Port(), jump.User(), jump.ClientKeyFile()))

	r := Resolver{SSHConfigPath: cfg}
	h := dest.ConfigHost()
	h.KnownHosts = kh
	h.ProxyJump = "bastion"
	tg, err := r.Resolve("dest", h)
	if err != nil {
		t.Fatal(err)
	}
	if tg.Jump == nil || tg.Jump.Addr != jump.Addr() || tg.Jump.User != jump.User() {
		t.Fatalf("jump = %+v", tg.Jump)
	}

	p := newPool(t, Options{})
	out, _, res := run(t, p, tg, "printf via-jump")
	if out != "via-jump" || res.Exit != 0 {
		t.Fatalf("out=%q res=%+v", out, res)
	}
	if jump.ForwardCount() != 1 || dest.ConnCount() != 1 || jump.ExecCount() != 0 {
		t.Fatalf("forwards=%d destConns=%d jumpExecs=%d", jump.ForwardCount(), dest.ConnCount(), jump.ExecCount())
	}
}

func TestProxyJumpChainBuiltManually(t *testing.T) {
	jump := sshtest.New(t, sshtest.WithPortForward())
	dest := sshtest.New(t)
	jt := targetFor(t, jump)
	dt := targetFor(t, dest)
	dt.Jump = jt

	p := newPool(t, Options{})
	if out, _, _ := run(t, p, dt, "printf hop"); out != "hop" {
		t.Fatalf("out = %q", out)
	}
	// Closing the pool must close the jump connection too.
	_ = p.Close()
	eventually(t, 5*time.Second, "jump connection closed", func() bool { return jump.ActiveConns() == 0 })
}

func TestProxyJumpFailureNamesHop(t *testing.T) {
	jump := sshtest.New(t) // forwarding disabled
	dest := sshtest.New(t)
	dt := targetFor(t, dest)
	dt.Jump = targetFor(t, jump)
	p := newPool(t, Options{DialAttempts: 1})
	_, err := p.Exec(ctxT(t), dt, ExecRequest{Cmd: "true"})
	if err == nil {
		t.Fatal("expected error")
	}
}
