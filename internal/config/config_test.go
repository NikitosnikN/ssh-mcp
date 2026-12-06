package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadMissingFileReturnsDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Defaults.Mode != "standard" || cfg.Defaults.IdleTTL.D() != 30*time.Minute {
		t.Fatalf("unexpected defaults: %+v", cfg.Defaults)
	}
	if cfg.Defaults.Storage.MaxSize != 1<<30 || cfg.HTTP.Listen != "127.0.0.1:7422" {
		t.Fatalf("unexpected defaults: %+v %+v", cfg.Defaults.Storage, cfg.HTTP)
	}
}

func TestLoadFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	data := `
defaults:
  idle_ttl: 5m
  storage: {dir: /var/tmp, max_size: 2GiB, inline_max: 32KiB}
  output: {max_lines: 10}
hosts:
  prod:
    address: 1.2.3.4
    user: root
    identity: ~/.ssh/key
    readonly: {sandbox: bwrap}
  critical:
    address: 10.0.0.5
    mode: readonly
    max_mode: readonly
policy:
  extra_allow:
    - {cmd: clickhouse-client, require: ["--readonly=1"]}
`
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Defaults.IdleTTL.D() != 5*time.Minute {
		t.Errorf("idle_ttl = %v", cfg.Defaults.IdleTTL.D())
	}
	if cfg.Defaults.Storage.MaxSize != 2<<30 || cfg.Defaults.Storage.InlineMax != 32<<10 {
		t.Errorf("storage = %+v", cfg.Defaults.Storage)
	}
	if cfg.Defaults.Output.MaxLines != 10 || cfg.Defaults.Output.MaxBytes != 8<<10 {
		t.Errorf("output = %+v", cfg.Defaults.Output)
	}
	home, _ := os.UserHomeDir()
	if got := cfg.Hosts["prod"].Identity; got != filepath.Join(home, ".ssh/key") {
		t.Errorf("identity = %q", got)
	}
	if cfg.Hosts["critical"].MaxMode != "readonly" {
		t.Errorf("max_mode not parsed")
	}
	if len(cfg.Policy.ExtraAllow) != 1 || cfg.Policy.ExtraAllow[0].Require[0] != "--readonly=1" {
		t.Errorf("extra_allow = %+v", cfg.Policy.ExtraAllow)
	}
}

func TestValidate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte("hosts:\n  a:\n    mode: god\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("expected invalid mode error")
	}
}

func TestParseByteSize(t *testing.T) {
	cases := map[string]int64{"1GiB": 1 << 30, "64KiB": 64 << 10, "8KB": 8000, "100": 100, "1.5MiB": 3 << 19}
	for in, want := range cases {
		got, err := ParseByteSize(in)
		if err != nil || got != want {
			t.Errorf("ParseByteSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := ParseByteSize("lots"); err == nil {
		t.Error("expected error")
	}
}
