package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAddr(t *testing.T) {
	cases := map[string]string{
		"5432":            "localhost:5432",
		":8080":           "localhost:8080",
		"db:5432":         "db:5432",
		"0.0.0.0:80":      "0.0.0.0:80",
		"[::1]:9000":      "[::1]:9000",
		" 10.0.0.5:6379 ": "10.0.0.5:6379",
	}
	for in, want := range cases {
		got, err := ParseAddr(in, "localhost")
		if err != nil || got != want {
			t.Errorf("ParseAddr(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "abc", "host:", "1:2:3", "70000", "db:-1"} {
		if _, err := ParseAddr(bad, "localhost"); err == nil {
			t.Errorf("ParseAddr(%q): want error", bad)
		}
	}
}

func TestLoadTransferAndForwards(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	data := `
transfer:
  local_roots: ["~/work", "/srv/data"]
  deny_local: ["**/*.pem"]
  max_files: 50
agents:
  remote_forwards: true
forwards:
  pg: {host: prod, remote: 5432, local: 15432, autostart: true}
  web: {host: prod, remote: 8080, local: "3000", reverse: true}
`
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	if cfg.Transfer.LocalRoots[0] != filepath.Join(home, "work") || cfg.Transfer.MaxFiles != 50 {
		t.Fatalf("transfer = %+v", cfg.Transfer)
	}
	if !cfg.Agents.RemoteForwards {
		t.Fatal("remote_forwards not loaded")
	}
	pg := cfg.Forwards["pg"]
	if pg.Host != "prod" || pg.Remote != "5432" || pg.Local != "15432" || !pg.Autostart || !cfg.Forwards["web"].Reverse {
		t.Fatalf("forwards = %+v", cfg.Forwards)
	}
}

func TestValidateForwards(t *testing.T) {
	cases := map[string]ForwardPreset{
		"host":    {Remote: "1"},
		"remote:": {Host: "h"},
		"invalid": {Host: "h", Remote: "x:y"},
		"local":   {Host: "h", Remote: "80", Reverse: true},
	}
	for want, f := range cases {
		c := Default()
		c.Forwards = map[string]ForwardPreset{"f": f}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: err = %v, want %q", f, err, want)
		}
	}
}
