package sshtest

import (
	"testing"

	"golang.org/x/crypto/ssh"
)

func dialWith(s *Server, user string, auth ...ssh.AuthMethod) error {
	cfg := s.ClientConfig()
	cfg.User = user
	cfg.Auth = auth
	c, err := ssh.Dial("tcp", s.Addr(), cfg)
	if err == nil {
		_ = c.Close()
	}
	return err
}

func kbdAnswer(answer string, echoSeen *[]bool) ssh.AuthMethod {
	return ssh.KeyboardInteractive(func(_, _ string, qs []string, echos []bool) ([]string, error) {
		if echoSeen != nil {
			*echoSeen = append(*echoSeen, echos...)
		}
		out := make([]string, len(qs))
		for i := range out {
			out[i] = answer
		}
		return out, nil
	})
}

func TestWithPassword(t *testing.T) {
	s := New(t, WithPassword("s3cret"))
	if err := dialWith(s, s.User(), ssh.Password("s3cret")); err != nil {
		t.Fatalf("correct password rejected: %v", err)
	}
	if err := dialWith(s, s.User(), ssh.Password("nope")); err == nil {
		t.Fatal("wrong password accepted")
	}
	if err := dialWith(s, "root", ssh.Password("s3cret")); err == nil {
		t.Fatal("wrong user accepted")
	}
	// Public key auth keeps working.
	if err := dialWith(s, s.User(), ssh.PublicKeys(s.ClientSigner())); err != nil {
		t.Fatalf("public key rejected: %v", err)
	}
	c := dial(t, s)
	if out, _, code := run(t, c, "printf ok", ""); out != "ok" || code != 0 {
		t.Fatalf("out=%q code=%d", out, code)
	}
}

func TestWithoutPublicKey(t *testing.T) {
	s := New(t, WithPassword("pw"), WithoutPublicKey())
	if err := dialWith(s, s.User(), ssh.PublicKeys(s.ClientSigner())); err == nil {
		t.Fatal("public key accepted despite WithoutPublicKey")
	}
	if err := dialWith(s, s.User(), ssh.Password("pw")); err != nil {
		t.Fatalf("password rejected: %v", err)
	}
}

func TestWithKeyboardInteractive(t *testing.T) {
	s := New(t, WithKeyboardInteractive("kb"), WithoutPublicKey())
	var echos []bool
	if err := dialWith(s, s.User(), kbdAnswer("kb", &echos)); err != nil {
		t.Fatalf("correct answer rejected: %v", err)
	}
	if len(echos) != 1 || echos[0] {
		t.Fatalf("echo flags = %v, want one echo-off prompt", echos)
	}
	if err := dialWith(s, s.User(), kbdAnswer("bad", nil)); err == nil {
		t.Fatal("wrong answer accepted")
	}
	if err := dialWith(s, "root", kbdAnswer("kb", nil)); err == nil {
		t.Fatal("wrong user accepted")
	}
	// Password auth is not enabled on this server.
	if err := dialWith(s, s.User(), ssh.Password("kb")); err == nil {
		t.Fatal("password accepted on keyboard-interactive-only server")
	}
}
