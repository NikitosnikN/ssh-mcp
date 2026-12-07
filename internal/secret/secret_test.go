package secret

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func useMem(t *testing.T) *Mem {
	t.Helper()
	old := Backend
	m := &Mem{}
	Backend = m
	t.Cleanup(func() { Backend = old })
	return m
}

func TestValidRef(t *testing.T) {
	tests := []struct {
		ref     string
		wantErr bool
	}{
		{"", false},
		{"keyring", false},
		{"env:FOO", false},
		{"file:/tmp/x", false},
		{"file:~/x", false},
		{"env:", true},
		{"file:", true},
		{"plaintext", true},
		{"Keyring", true},
		{"env", true},
	}
	for _, tc := range tests {
		err := ValidRef(tc.ref)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidRef(%q) err = %v, wantErr %v", tc.ref, err, tc.wantErr)
		}
	}
}

func TestInvalidRefDoesNotEchoValue(t *testing.T) {
	_, err := Resolve("hunter2", "h", KindPassword)
	if err == nil || !strings.Contains(err.Error(), "invalid secret reference") || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveEmpty(t *testing.T) {
	v, err := Resolve("", "h", KindPassword)
	if err != nil || v != "" {
		t.Fatalf("v=%q err=%v", v, err)
	}
}

func TestResolveKeyring(t *testing.T) {
	m := useMem(t)
	if _, err := Resolve("keyring", "web", KindPassword); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: err = %v", err)
	}
	if err := m.Set(Service, "web/password", "pw1"); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(Service, "web/passphrase", "pp1"); err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[string]string{KindPassword: "pw1", KindPassphrase: "pp1"} {
		got, err := Resolve("keyring", "web", kind)
		if err != nil || got != want {
			t.Fatalf("kind %s: got %q err %v", kind, got, err)
		}
	}
	if _, err := Resolve("keyring", "other", KindPassword); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other alias: err = %v", err)
	}
}

type failingKeyring struct{ Mem }

func (*failingKeyring) Get(string, string) (string, error) { return "", errors.New("locked") }
func (*failingKeyring) Set(string, string, string) error   { return errors.New("locked") }
func (*failingKeyring) Delete(string, string) error        { return errors.New("locked") }

func TestKeyringBackendErrors(t *testing.T) {
	old := Backend
	Backend = &failingKeyring{}
	t.Cleanup(func() { Backend = old })

	if _, err := Resolve("keyring", "h", KindPassword); err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("Resolve err = %v", err)
	}
	if _, err := Store("h", KindPassword, "x"); err == nil || !strings.Contains(err.Error(), "file: or env:") {
		t.Fatalf("Store err = %v", err)
	}
	if err := Delete("h", KindPassword); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Fatalf("Delete err = %v", err)
	}
}

func TestResolveEnv(t *testing.T) {
	t.Setenv("SSHMCP_TEST_SECRET", "from-env")
	got, err := Resolve("env:SSHMCP_TEST_SECRET", "h", KindPassword)
	if err != nil || got != "from-env" {
		t.Fatalf("got %q err %v", got, err)
	}
	t.Setenv("SSHMCP_TEST_EMPTY", "")
	got, err = Resolve("env:SSHMCP_TEST_EMPTY", "h", KindPassword)
	if err != nil || got != "" {
		t.Fatalf("empty set var: got %q err %v", got, err)
	}
	_, err = Resolve("env:SSHMCP_TEST_UNSET_VAR", "h", KindPassword)
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "SSHMCP_TEST_UNSET_VAR") {
		t.Fatalf("unset: err = %v", err)
	}
}

func TestResolveFile(t *testing.T) {
	dir := t.TempDir()
	tests := []struct{ name, content, want string }{
		{"plain", "secret", "secret"},
		{"newline", "secret\n", "secret"},
		{"crlf", "secret\r\n", "secret"},
		{"inner-space", " a b \n", " a b "},
		{"empty", "", ""},
	}
	for _, tc := range tests {
		p := filepath.Join(dir, tc.name)
		if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := Resolve("file:"+p, "h", KindPassphrase)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %q err %v, want %q", tc.name, got, err, tc.want)
		}
	}

	_, err := Resolve("file:"+filepath.Join(dir, "missing"), "h", KindPassphrase)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing file: err = %v", err)
	}
	// A directory is a read error, not "not found".
	if _, err := Resolve("file:"+dir, "h", KindPassphrase); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("directory: err = %v", err)
	}
}

func TestResolveFileHomeExpansion(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.WriteFile(filepath.Join(home, "pw"), []byte("homey\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Resolve("file:~/pw", "h", KindPassword)
	if err != nil || got != "homey" {
		t.Fatalf("got %q err %v", got, err)
	}
}

func TestResolveInvalid(t *testing.T) {
	for _, ref := range []string{"hunter2", "env:", "file:"} {
		if _, err := Resolve(ref, "h", KindPassword); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Resolve(%q) err = %v", ref, err)
		}
	}
}

func TestStoreDeleteRoundtrip(t *testing.T) {
	m := useMem(t)
	ref, err := Store("db", KindPassword, "pw")
	if err != nil || ref != RefKeyring {
		t.Fatalf("ref=%q err=%v", ref, err)
	}
	if got := m.M[Service+"\x00"+Account("db", KindPassword)]; got != "pw" {
		t.Fatalf("stored = %q", got)
	}
	got, err := Resolve(ref, "db", KindPassword)
	if err != nil || got != "pw" {
		t.Fatalf("got %q err %v", got, err)
	}
	// Overwrite.
	if _, err := Store("db", KindPassword, "pw2"); err != nil {
		t.Fatal(err)
	}
	if got, _ := Resolve(ref, "db", KindPassword); got != "pw2" {
		t.Fatalf("after overwrite: %q", got)
	}
	if err := Delete("db", KindPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(ref, "db", KindPassword); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: err = %v", err)
	}
	// Deleting a missing secret is not an error.
	if err := Delete("db", KindPassword); err != nil {
		t.Fatalf("second delete: %v", err)
	}
}

func TestAccount(t *testing.T) {
	if got := Account("web", KindPassphrase); got != "web/passphrase" {
		t.Fatalf("Account = %q", got)
	}
}
