package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestSetHostValidation(t *testing.T) {
	tests := []struct {
		name    string
		alias   string
		h       Host
		wantErr string
	}{
		{"ok", "prod-1.eu_west", Host{Address: "1.2.3.4"}, ""},
		{"max length", strings.Repeat("a", 64), Host{}, ""},
		{"too long", strings.Repeat("a", 65), Host{}, "invalid host alias"},
		{"empty", "", Host{}, "invalid host alias"},
		{"leading dash", "-x", Host{}, "invalid host alias"},
		{"leading dot", ".x", Host{}, "invalid host alias"},
		{"space", "a b", Host{}, "invalid host alias"},
		{"slash", "a/b", Host{}, "invalid host alias"},
		{"bad mode", "a", Host{Mode: "root"}, "hosts.a.mode"},
		{"bad max_mode", "a", Host{MaxMode: "x"}, "hosts.a.max_mode"},
		{"bad sandbox", "a", Host{Readonly: ReadonlyOpts{Sandbox: "docker"}}, "hosts.a.readonly.sandbox"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{} // nil map must be initialized
			err := cfg.SetHost(tt.alias, tt.h)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if _, ok := cfg.Host(tt.alias); !ok {
					t.Fatal("host not stored")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if len(cfg.HostNames()) != 0 {
				t.Error("invalid host was stored")
			}
		})
	}
}

func TestSetHostExpandsHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg := Default()
	if err := cfg.SetHost("a", Host{Identity: "~/.ssh/key", KnownHosts: "~/kh"}); err != nil {
		t.Fatal(err)
	}
	h, _ := cfg.Host("a")
	if h.Identity != filepath.Join(home, ".ssh/key") || h.KnownHosts != filepath.Join(home, "kh") {
		t.Fatalf("not expanded: %+v", h)
	}
}

func TestHostNamesSortedAndRemove(t *testing.T) {
	cfg := Default()
	for _, a := range []string{"b", "c", "a"} {
		if err := cfg.SetHost(a, Host{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := cfg.HostNames(); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Fatalf("names = %v", got)
	}
	if !cfg.RemoveHost("b") || cfg.RemoveHost("b") || cfg.RemoveHost("zzz") {
		t.Fatal("RemoveHost result wrong")
	}
	if got := cfg.HostNames(); !reflect.DeepEqual(got, []string{"a", "c"}) {
		t.Fatalf("names = %v", got)
	}
	var empty Config
	if empty.RemoveHost("x") {
		t.Error("removal from nil map reported true")
	}
}

func TestSavePath(t *testing.T) {
	t.Setenv("SSH_MCP_CONFIG", "/tmp/default.yaml")
	if got := (&Config{}).SavePath(); got != "/tmp/default.yaml" {
		t.Errorf("default: %q", got)
	}
	if got := (&Config{Path: "/x/c.yaml"}).SavePath(); got != "/x/c.yaml" {
		t.Errorf("explicit: %q", got)
	}
}

func TestAgentsValidateAndLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte("agents:\n  manage_hosts: true\n  max_mode: readonly\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Agents.ManageHosts || cfg.Agents.MaxMode != "readonly" {
		t.Fatalf("agents = %+v", cfg.Agents)
	}
	if err := os.WriteFile(p, []byte("agents:\n  max_mode: root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "agents.max_mode") {
		t.Fatalf("err = %v", err)
	}
	if def := Default(); def.Agents.ManageHosts || def.Agents.MaxMode != "" {
		t.Errorf("defaults not off: %+v", def.Agents)
	}
}

func TestConcurrentHostAccess(t *testing.T) {
	cfg := Default()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				alias := fmt.Sprintf("h%d", i%10)
				switch (i + w) % 5 {
				case 0, 1:
					_ = cfg.SetHost(alias, Host{Address: "x"})
				case 2:
					cfg.RemoveHost(alias)
				case 3:
					cfg.Host(alias)
				default:
					cfg.HostNames()
					_ = cfg.Validate()
				}
			}
		}()
	}
	wg.Wait()
}
