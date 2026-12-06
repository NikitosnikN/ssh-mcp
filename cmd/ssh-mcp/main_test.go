package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/client"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// TestServeAndCLIEndToEnd runs the real `serve` (real engine) and the
// real CLI against it: health, transport, error mapping and graceful stop.
func TestServeAndCLIEndToEnd(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	dir := t.TempDir()
	cfg := "hosts: {}\naudit:\n  file: " + filepath.Join(dir, "audit.jsonl") + "\ndefaults:\n  storage:\n    dir: " + dir + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)

	ctx, cancel := context.WithCancel(context.Background())
	var serveErr bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- serve(ctx, []string{"--config", cfgPath, "--listen", addr}, &serveErr) }()

	base := "http://" + addr
	deadline := time.Now().Add(10 * time.Second)
	for (&client.Client{BaseURL: base}).Healthz(context.Background()) != nil {
		if time.Now().After(deadline) {
			t.Fatalf("server not up: %s", serveErr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	var out, errb bytes.Buffer
	cli := newCLI(strings.NewReader(""), &out, &errb)
	cli.Getenv = func(k string) string { return map[string]string{"SSH_MCP_URL": base, "SSH_MCP_NO_AUTOSTART": "1"}[k] }
	if code := cli.Run(ctx, []string{"hosts"}); code != client.ExitOK || !strings.Contains(out.String(), "no hosts configured") {
		t.Errorf("hosts: code %d out %q stderr %q", code, out.String(), errb.String())
	}
	// Errors from the engine map to exit 1.
	errb.Reset()
	if code := cli.Run(ctx, []string{"run", "nope", "id"}); code != client.ExitFail || !strings.Contains(errb.String(), "unknown host") {
		t.Errorf("run unknown host: code %d stderr %q", code, errb.String())
	}
	out.Reset()
	if code := cli.Run(ctx, []string{"version"}); code != 0 || !strings.HasPrefix(out.String(), "ssh-mcp ") {
		t.Errorf("version: %d %q", code, out.String())
	}

	cancel()
	select {
	case code := <-done:
		if code != client.ExitOK {
			t.Errorf("serve exit %d: %s", code, serveErr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}

func TestServeRefusesUnsafeListen(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	_ = os.WriteFile(cfgPath, []byte("hosts: {}\n"), 0o600)
	var errb bytes.Buffer
	code := serve(context.Background(), []string{"--config", cfgPath, "--listen", "0.0.0.0:0"}, &errb)
	if code != client.ExitUsage || !strings.Contains(errb.String(), "refusing") {
		t.Errorf("code %d stderr %q", code, errb.String())
	}
}

func TestServeUsageErrors(t *testing.T) {
	var errb bytes.Buffer
	if code := serve(context.Background(), []string{"--bogus"}, &errb); code != client.ExitUsage {
		t.Errorf("bad flag: %d", code)
	}
	if code := serve(context.Background(), []string{"--config", filepath.Join(t.TempDir(), "x.yaml"), "--tls-cert", "c.pem"}, &errb); code != client.ExitUsage {
		t.Errorf("cert without key: %d (%s)", code, errb.String())
	}
}

func TestServeHelpAndDispatchFromCLI(t *testing.T) {
	var out, errb bytes.Buffer
	cli := newCLI(strings.NewReader(""), &out, &errb)
	cli.Getenv = func(string) string { return "" }
	if code := cli.Run(context.Background(), []string{"serve", "--help"}); code != client.ExitOK || !strings.Contains(errb.String(), "--detach") {
		t.Errorf("serve --help: code %d stderr %q", code, errb.String())
	}
	errb.Reset()
	if code := cli.Run(context.Background(), []string{"serve", "--bogus"}); code != client.ExitUsage {
		t.Errorf("serve --bogus: code %d", code)
	}
}
