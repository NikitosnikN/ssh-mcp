package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func TestTrustHostRecordsKey(t *testing.T) {
	srv := sshtest.New(t)
	h := srv.ConfigHost()
	dir := t.TempDir()
	kh := filepath.Join(dir, "known_hosts")
	cfg := fmt.Sprintf("hosts:\n  box:\n    address: %s\n    port: %d\n    user: %s\n    identity: %s\n    known_hosts: %s\n",
		h.Address, h.Port, h.User, h.Identity, kh)
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_MCP_CONFIG", cfgPath)

	if err := trustHost(context.Background(), "box"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(kh)
	if err != nil || !strings.Contains(string(b), "ssh-") {
		t.Fatalf("known_hosts: %q (%v)", b, err)
	}
	// Idempotent.
	if err := trustHost(context.Background(), "box"); err != nil {
		t.Fatal(err)
	}
	if err := trustHost(context.Background(), "nope"); err == nil || !strings.Contains(err.Error(), "unknown host") {
		t.Errorf("unknown host: %v", err)
	}
}
