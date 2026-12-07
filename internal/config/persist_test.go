package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `# global comment
defaults:
  mode: readonly # keep it safe
hosts:
  # the production box
  prod:
    address: 1.2.3.4
    user: root # admin
policy:
  deny_paths: [/secret]
`

func writeSample(t *testing.T, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(sample), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSaveHostRoundTripKeepsComments(t *testing.T) {
	p := writeSample(t, 0o640)
	h := Host{
		Address: "10.0.0.5", Port: 2222, User: "ops", Identity: "/k", ProxyJump: "jump",
		Mode: "readonly", MaxMode: "standard", Readonly: ReadonlyOpts{Sandbox: "bwrap"},
	}
	if err := SaveHost(p, "new", h); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	out := string(raw)
	for _, want := range []string{"# global comment", "# keep it safe", "# the production box", "# admin", "deny_paths"} {
		if !strings.Contains(out, want) {
			t.Errorf("lost %q:\n%s", want, out)
		}
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("reload: %v\n%s", err, out)
	}
	got, ok := cfg.Host("new")
	if !ok || got != h {
		t.Fatalf("host = %+v (%v), want %+v", got, ok, h)
	}
	if prod, _ := cfg.Host("prod"); prod.Address != "1.2.3.4" || prod.User != "root" {
		t.Errorf("existing host changed: %+v", prod)
	}
	if cfg.Defaults.Mode != "readonly" || len(cfg.Policy.DenyPaths) != 1 {
		t.Errorf("other sections changed: %+v %+v", cfg.Defaults, cfg.Policy)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want 0640", st.Mode().Perm())
	}
}

func TestSaveHostWritesOriginAndLoadsIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := SaveHost(path, "ag", Host{Address: "h", Origin: "agent", Password: "keyring"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "origin: agent") || !strings.Contains(string(b), "password: keyring") {
		t.Errorf("file:\n%s", b)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := cfg.Host("ag"); h.Origin != "agent" || h.Password != "keyring" {
		t.Errorf("loaded %+v", h)
	}
}

func TestSaveHostOmitsEmptyFields(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := SaveHost(p, "min", Host{Address: "h"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if got, want := string(raw), "hosts:\n  min:\n    address: h\n"; got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestSaveHostReplacesExisting(t *testing.T) {
	p := writeSample(t, 0o600)
	if err := SaveHost(p, "prod", Host{Address: "9.9.9.9"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := cfg.Host("prod")
	if h.Address != "9.9.9.9" || h.User != "" || len(cfg.HostNames()) != 1 {
		t.Fatalf("host = %+v names=%v", h, cfg.HostNames())
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), "# the production box") {
		t.Errorf("head comment lost:\n%s", raw)
	}
}

func TestSaveHostCreatesMissingFileAndDir(t *testing.T) {
	base := t.TempDir()
	p := filepath.Join(base, "sub", "dir", "config.yaml")
	if err := SaveHost(p, "a", Host{Address: "h"}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %v, want 0600", st.Mode().Perm())
	}
	ds, _ := os.Stat(filepath.Dir(p))
	if ds.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v, want 0700", ds.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(p))
	if len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
}

func TestSaveHostEmptyAndNullHosts(t *testing.T) {
	for name, content := range map[string]string{
		"empty file": "",
		"null hosts": "hosts:\nother: 1\n",
		"comment":    "# only a comment\n",
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "c.yaml")
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := SaveHost(p, "a", Host{Address: "h"}); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatal(err)
			}
			if h, ok := cfg.Host("a"); !ok || h.Address != "h" {
				t.Fatalf("host missing: %+v", h)
			}
		})
	}
}

func TestSaveHostDefaultPath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "env.yaml")
	t.Setenv("SSH_MCP_CONFIG", p)
	if err := SaveHost("", "a", Host{Address: "h"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
	if err := DeleteHost("", "a"); err != nil {
		t.Fatal(err)
	}
	cfg, _ := Load(p)
	if len(cfg.HostNames()) != 0 {
		t.Errorf("hosts left: %v", cfg.HostNames())
	}
}

func TestSaveHostRejectsBadInput(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := SaveHost(p, "bad alias", Host{}); err == nil {
		t.Error("bad alias accepted")
	}
	if err := SaveHost(p, "a", Host{Mode: "nope"}); err == nil {
		t.Error("bad mode accepted")
	}
	if _, err := os.Stat(p); err == nil {
		t.Error("file created for invalid input")
	}
	if err := os.WriteFile(p, []byte("hosts: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveHost(p, "a", Host{}); err == nil {
		t.Error("corrupt file accepted")
	}
	if raw, _ := os.ReadFile(p); string(raw) != "hosts: [unclosed\n" {
		t.Errorf("corrupt file modified: %q", raw)
	}
}

func TestDeleteHost(t *testing.T) {
	p := writeSample(t, 0o600)
	if err := SaveHost(p, "other", Host{Address: "o"}); err != nil {
		t.Fatal(err)
	}
	if err := DeleteHost(p, "prod"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if names := cfg.HostNames(); len(names) != 1 || names[0] != "other" {
		t.Fatalf("names = %v", names)
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), "# global comment") || !strings.Contains(string(raw), "deny_paths") {
		t.Errorf("other content lost:\n%s", raw)
	}

	// Missing alias leaves the file byte-for-byte unchanged.
	before, _ := os.ReadFile(p)
	if err := DeleteHost(p, "ghost"); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Error("file rewritten for missing alias")
	}
}

func TestDeleteHostMissingFileOrSection(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "none.yaml")
	if err := DeleteHost(p, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Error("DeleteHost created a file")
	}
	q := filepath.Join(dir, "nohosts.yaml")
	if err := os.WriteFile(q, []byte("defaults: {mode: standard}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := DeleteHost(q, "a"); err != nil {
		t.Fatal(err)
	}
}

func TestSaveHostThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.yaml")
	if err := os.WriteFile(real, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("symlinks unsupported")
	}
	if err := SaveHost(link, "n", Host{Address: "h"}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Lstat(link); st.Mode()&os.ModeSymlink == 0 {
		t.Error("symlink replaced by a regular file")
	}
	cfg, _ := Load(real)
	if _, ok := cfg.Host("n"); !ok {
		t.Error("host not written to the link target")
	}
}
