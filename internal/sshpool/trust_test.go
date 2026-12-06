package sshpool

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func targetWithKnownHosts(t *testing.T, srv *sshtest.Server, kh string) *Target {
	t.Helper()
	h := srv.ConfigHost()
	h.KnownHosts = kh
	tg, err := Resolver{}.Resolve("untrusted", h)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestUnknownHostKeyRejected(t *testing.T) {
	srv := sshtest.New(t)
	for name, kh := range map[string]string{
		"missing file": filepath.Join(t.TempDir(), "known_hosts"),
		"empty file":   emptyFile(t),
	} {
		t.Run(name, func(t *testing.T) {
			tg := targetWithKnownHosts(t, srv, kh)
			p := newPool(t, Options{DialAttempts: 3})
			before := srv.ConnCount()
			_, err := p.Exec(ctxT(t), tg, ExecRequest{Cmd: "true"})
			var hk *HostKeyError
			if !errors.As(err, &hk) {
				t.Fatalf("err = %v, want *HostKeyError", err)
			}
			if hk.Changed || hk.Alias != "untrusted" || !strings.HasPrefix(hk.Fingerprint, "SHA256:") {
				t.Fatalf("hk = %+v", hk)
			}
			if !strings.Contains(err.Error(), "ssh-mcp trust untrusted") {
				t.Fatalf("message lacks guidance: %v", err)
			}
			if srv.ExecCount() != 0 {
				t.Fatal("command ran on an untrusted host")
			}
			if n := srv.ConnCount() - before; n != 1 {
				t.Fatalf("permanent failure was retried: %d connections", n)
			}
		})
	}
}

func emptyFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, p, "")
	return p
}

func TestChangedHostKeyRejected(t *testing.T) {
	srv := sshtest.New(t)
	other := sshtest.New(t)
	// known_hosts says "srv's address has other's key".
	kh := filepath.Join(t.TempDir(), "known_hosts")
	line := strings.Replace(string(mustRead(t, other.KnownHostsFile())), knownhosts.Normalize(other.Addr()), knownhosts.Normalize(srv.Addr()), 1)
	writeFile(t, kh, line)

	p := newPool(t, Options{})
	_, err := p.Exec(ctxT(t), targetWithKnownHosts(t, srv, kh), ExecRequest{Cmd: "true"})
	var hk *HostKeyError
	if !errors.As(err, &hk) || !hk.Changed {
		t.Fatalf("err = %v, want changed *HostKeyError", err)
	}
	if !strings.Contains(err.Error(), "CHANGED") {
		t.Fatalf("message = %v", err)
	}
	if _, terr := Trust(ctxT(t), targetWithKnownHosts(t, srv, kh), ""); terr == nil {
		t.Fatal("Trust must refuse to replace a different key")
	}
	if got := string(mustRead(t, kh)); got != line {
		t.Fatal("known_hosts was modified")
	}
}

func TestTrustThenConnect(t *testing.T) {
	srv := sshtest.New(t)
	kh := filepath.Join(t.TempDir(), "sub", "known_hosts") // parent dir does not exist
	tg := targetWithKnownHosts(t, srv, kh)
	p := newPool(t, Options{})

	if _, err := p.Exec(ctxT(t), tg, ExecRequest{Cmd: "true"}); err == nil {
		t.Fatal("expected rejection before Trust")
	}
	fp, err := Trust(ctxT(t), tg, "")
	if err != nil {
		t.Fatal(err)
	}
	if want := ssh.FingerprintSHA256(srv.HostKey()); fp != want {
		t.Fatalf("fingerprint = %q, want %q", fp, want)
	}
	if out, _, res := run(t, p, tg, "printf trusted"); out != "trusted" || res.Exit != 0 {
		t.Fatalf("out=%q res=%+v", out, res)
	}
	st, err := os.Stat(kh)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("known_hosts: %v %v", st, err)
	}
	if srv.ExecCount() != 1 {
		t.Fatalf("exec count = %d", srv.ExecCount())
	}
}

func TestTrustIsIdempotentAndAppends(t *testing.T) {
	a := sshtest.New(t)
	b := sshtest.New(t)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, kh, "# comment without trailing newline")

	ta := targetWithKnownHosts(t, a, kh)
	tb := targetWithKnownHosts(t, b, kh)
	for _, tg := range []*Target{ta, ta, tb} {
		if _, err := Trust(ctxT(t), tg, kh); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSpace(string(mustRead(t, kh))), "\n")
	if len(lines) != 3 || lines[0] != "# comment without trailing newline" {
		t.Fatalf("known_hosts = %q", lines)
	}
	p := newPool(t, Options{})
	run(t, p, ta, "true")
	run(t, p, tb, "true")
}

func TestTrustExplicitPathOverridesTarget(t *testing.T) {
	srv := sshtest.New(t)
	tg := targetWithKnownHosts(t, srv, filepath.Join(t.TempDir(), "unused"))
	other := filepath.Join(t.TempDir(), "other_known_hosts")
	if _, err := Trust(ctxT(t), tg, other); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mustRead(t, other)), "ssh-ed25519") {
		t.Fatal("key not written to the explicit path")
	}
	if _, err := os.Stat(tg.KnownHosts); err == nil {
		t.Fatal("target's own known_hosts must not be touched")
	}
}

func TestTrustUnreachable(t *testing.T) {
	srv := sshtest.New(t)
	tg := targetWithKnownHosts(t, srv, filepath.Join(t.TempDir(), "kh"))
	srv.Close()
	if _, err := Trust(ctxT(t), tg, ""); err == nil {
		t.Fatal("expected error")
	}
	if _, err := Trust(ctxT(t), &Target{Addr: "x:22"}, ""); err == nil {
		t.Fatal("expected error for missing known_hosts path")
	}
}
