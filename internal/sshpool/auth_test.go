package sshpool

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/secret"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

// encryptedKey writes the server's client key encrypted with pass and
// returns the file path.
func encryptedKey(t *testing.T, srv *sshtest.Server, pass string) string {
	t.Helper()
	raw, err := os.ReadFile(srv.ClientKeyFile())
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ssh.ParseRawPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "enc", []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "id_enc")
	if err := os.WriteFile(p, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPassphraseIdentity(t *testing.T) {
	srv := sshtest.New(t)
	key := encryptedKey(t, srv, "open sesame")
	t.Setenv("SSHMCP_T_PASSPHRASE", "open sesame")
	r := Resolver{DefaultKnownHosts: srv.KnownHostsFile()}

	h := srv.ConfigHost()
	h.Identity = key
	h.Passphrase = "env:SSHMCP_T_PASSPHRASE"
	tg, err := r.Resolve("enc", h)
	if err != nil {
		t.Fatal(err)
	}
	if tg.AuthNote != "" {
		t.Fatalf("unexpected note %q", tg.AuthNote)
	}
	p := newPool(t, Options{})
	if out, _, _ := run(t, p, tg, "printf ok"); out != "ok" {
		t.Fatalf("out = %q", out)
	}

	t.Run("passphrase from file", func(t *testing.T) {
		pf := filepath.Join(t.TempDir(), "pp")
		writeFile(t, pf, "open sesame\n")
		h := h
		h.Passphrase = "file:" + pf
		tg, err := r.Resolve("enc", h)
		if err != nil {
			t.Fatal(err)
		}
		if out, _, _ := run(t, newPool(t, Options{}), tg, "printf ok"); out != "ok" {
			t.Fatalf("out = %q", out)
		}
	})

	t.Run("passphrase from keyring", func(t *testing.T) {
		old := secret.Backend
		m := &secret.Mem{}
		secret.Backend = m
		t.Cleanup(func() { secret.Backend = old })
		if _, err := secret.Store("enc", secret.KindPassphrase, "open sesame"); err != nil {
			t.Fatal(err)
		}
		h := h
		h.Passphrase = secret.RefKeyring
		tg, err := r.Resolve("enc", h)
		if err != nil {
			t.Fatal(err)
		}
		if out, _, _ := run(t, newPool(t, Options{}), tg, "printf ok"); out != "ok" {
			t.Fatalf("out = %q", out)
		}
	})

	t.Run("ssh_config identity file", func(t *testing.T) {
		cfg := filepath.Join(t.TempDir(), "config")
		writeFile(t, cfg, "Host enc\n    HostName "+srv.Host()+"\n    IdentityFile "+key+"\n")
		rr := Resolver{SSHConfigPath: cfg, DefaultKnownHosts: srv.KnownHostsFile()}
		tg, err := rr.Resolve("enc", config.Host{Port: srv.Port(), User: srv.User(), Passphrase: "env:SSHMCP_T_PASSPHRASE"})
		if err != nil {
			t.Fatal(err)
		}
		if out, _, _ := run(t, newPool(t, Options{}), tg, "printf ok"); out != "ok" {
			t.Fatalf("out = %q", out)
		}
	})
}

func TestPassphraseNotes(t *testing.T) {
	srv := sshtest.New(t)
	key := encryptedKey(t, srv, "right")
	r := Resolver{DefaultKnownHosts: srv.KnownHostsFile()}
	base := config.Host{Address: "x", User: "u", Identity: key}

	tests := []struct {
		name       string
		passphrase string
		env        map[string]string
		wantNote   string
	}{
		{"unset", "", nil, "is passphrase-protected (set passphrase: keyring|env:NAME|file:PATH for the host, or add the key to ssh-agent)"},
		{"wrong", "env:SSHMCP_T_PP", map[string]string{"SSHMCP_T_PP": "wrong"}, "identity file " + key + ": wrong passphrase"},
		{"missing env", "env:SSHMCP_T_PP_UNSET", nil, "passphrase: secret not found"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			h := base
			h.Passphrase = tc.passphrase
			// No agent and no usable key: the note is part of the error.
			_, err := r.Resolve("h", h)
			if err == nil || !strings.Contains(err.Error(), tc.wantNote) {
				t.Fatalf("err = %v, want note %q", err, tc.wantNote)
			}
			// With a password configured the host resolves and keeps the note.
			t.Setenv("SSHMCP_T_PW", "pw")
			h.Password = "env:SSHMCP_T_PW"
			tg, err := r.Resolve("h", h)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(tg.AuthNote, tc.wantNote) {
				t.Fatalf("AuthNote = %q, want %q", tg.AuthNote, tc.wantNote)
			}
		})
	}
}

func TestPasswordAuth(t *testing.T) {
	t.Setenv("SSHMCP_T_PW", "hunter2")
	tests := []struct {
		name string
		opts []sshtest.Option
	}{
		{"password", []sshtest.Option{sshtest.WithPassword("hunter2"), sshtest.WithoutPublicKey()}},
		{"keyboard-interactive", []sshtest.Option{sshtest.WithKeyboardInteractive("hunter2"), sshtest.WithoutPublicKey()}},
		{"password with public key available", []sshtest.Option{sshtest.WithPassword("hunter2")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshtest.New(t, tc.opts...)
			h := srv.ConfigHost()
			h.Identity = ""
			h.Password = "env:SSHMCP_T_PW"
			tg, err := Resolver{DefaultKnownHosts: srv.KnownHostsFile()}.Resolve("pw", h)
			if err != nil {
				t.Fatal(err)
			}
			if len(tg.Auth) != 2 {
				t.Fatalf("auth methods = %d, want password + keyboard-interactive", len(tg.Auth))
			}
			if out, _, res := run(t, newPool(t, Options{}), tg, "printf ok"); out != "ok" || res.Exit != 0 {
				t.Fatalf("out=%q res=%+v", out, res)
			}
		})
	}
}

func TestPasswordWrong(t *testing.T) {
	srv := sshtest.New(t, sshtest.WithPassword("right"), sshtest.WithoutPublicKey())
	t.Setenv("SSHMCP_T_PW", "wrong")
	h := srv.ConfigHost()
	h.Identity = ""
	h.Password = "env:SSHMCP_T_PW"
	tg, err := Resolver{DefaultKnownHosts: srv.KnownHostsFile()}.Resolve("pw", h)
	if err != nil {
		t.Fatal(err)
	}
	_, err = newPool(t, Options{}).Exec(ctxT(t), tg, ExecRequest{Cmd: "true"})
	if err == nil {
		t.Fatal("expected auth failure")
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Fatalf("error leaks the password: %v", err)
	}
}

func TestKbdAnswers(t *testing.T) {
	got := kbdAnswers("pw", []string{"User: ", "Password: ", "Code: "}, []bool{true, false, true})
	want := []string{"", "pw", ""}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("answers = %q, want %q", got, want)
		}
	}
	if got := kbdAnswers("pw", nil, nil); len(got) != 0 {
		t.Fatalf("no questions: %q", got)
	}
	// Missing echo info is treated as echoed: never answer with the password.
	if got := kbdAnswers("pw", []string{"x"}, nil); got[0] != "" {
		t.Fatalf("answer = %q", got[0])
	}
}

func TestPasswordResolveErrors(t *testing.T) {
	srv := sshtest.New(t)
	r := Resolver{DefaultKnownHosts: srv.KnownHostsFile()}

	t.Run("missing env", func(t *testing.T) {
		h := srv.ConfigHost()
		h.Password = "env:SSHMCP_T_MISSING"
		_, err := r.Resolve("web", h)
		if err == nil || !strings.Contains(err.Error(), `host "web": password:`) || !strings.Contains(err.Error(), "SSHMCP_T_MISSING") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing keyring entry", func(t *testing.T) {
		old := secret.Backend
		secret.Backend = &secret.Mem{}
		t.Cleanup(func() { secret.Backend = old })
		h := srv.ConfigHost()
		h.Password = secret.RefKeyring
		_, err := r.Resolve("web", h)
		if err == nil || !strings.Contains(err.Error(), `host "web": password:`) || !strings.Contains(err.Error(), "web/password") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("invalid ref", func(t *testing.T) {
		h := srv.ConfigHost()
		h.Password = "plaintext-secret"
		_, err := r.Resolve("web", h)
		if err == nil || !strings.Contains(err.Error(), "invalid secret reference") || strings.Contains(err.Error(), "plaintext-secret") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("no auth at all", func(t *testing.T) {
		_, err := r.Resolve("web", config.Host{Address: "x", User: "u"})
		if err == nil || !strings.Contains(err.Error(), "no usable authentication") || !strings.Contains(err.Error(), "password:") {
			t.Fatalf("err = %v", err)
		}
	})
}
