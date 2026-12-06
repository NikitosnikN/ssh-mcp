package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func newListener(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }

func TestShouldAutostart(t *testing.T) {
	refused := &TransportError{Err: fmt.Errorf("dial: %w", syscall.ECONNREFUSED)}
	timeout := &TransportError{Err: errors.New("i/o timeout")}
	tests := []struct {
		name     string
		url      string
		disabled bool
		err      error
		want     bool
	}{
		{"loopback refused", "http://127.0.0.1:7422", false, refused, true},
		{"localhost refused", "http://localhost:7422", false, refused, true},
		{"ipv6 loopback refused", "http://[::1]:7422", false, refused, true},
		{"disabled", "http://127.0.0.1:7422", true, refused, false},
		{"remote host", "http://10.1.2.3:7422", false, refused, false},
		{"https never", "https://127.0.0.1:7422", false, refused, false},
		{"timeout is not refusal", "http://127.0.0.1:7422", false, timeout, false},
		{"api error", "http://127.0.0.1:7422", false, &APIError{Status: 500}, false},
		{"nil error", "http://127.0.0.1:7422", false, nil, false},
		{"bad url", "://nope", false, refused, false},
	}
	for _, tc := range tests {
		if got := ShouldAutostart(tc.url, tc.disabled, tc.err); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestRealRefusedConnectionIsDetected(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	cl := &Client{BaseURL: "http://" + addr}
	_, err := cl.Call(context.Background(), "session", map[string]string{})
	if !ShouldAutostart(cl.BaseURL, false, err) {
		t.Fatalf("expected autostart for %v", err)
	}
}

func TestHostPortAndServeArgs(t *testing.T) {
	for in, want := range map[string]string{
		"http://127.0.0.1:7422": "127.0.0.1:7422",
		"http://localhost":      "localhost:80",
		"https://example.com":   "example.com:443",
		"http://[::1]:9":        "[::1]:9",
	} {
		if got, err := HostPort(in); err != nil || got != want {
			t.Errorf("HostPort(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := HostPort("nonsense"); err == nil {
		t.Error("expected error")
	}
	args, err := ServeArgsFor("http://127.0.0.1:8000")
	if err != nil || !reflect.DeepEqual(args, []string{"serve", "--listen", "127.0.0.1:8000"}) {
		t.Errorf("ServeArgsFor = %v, %v", args, err)
	}
}

func TestStripDetach(t *testing.T) {
	got := StripDetach([]string{"--listen", ":1", "--detach", "-detach=true", "--config", "c"})
	if !reflect.DeepEqual(got, []string{"--listen", ":1", "--config", "c"}) {
		t.Errorf("got %v", got)
	}
}

func TestHealthz(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()
	if err := (&Client{BaseURL: ts.URL}).Healthz(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := (&Client{BaseURL: ts.URL + "/x"}).Healthz(context.Background()); err == nil {
		t.Error("non-200 healthz must fail")
	}
}

func TestAPIErrorParsing(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"no such host"}}`))
	}))
	defer ts.Close()
	_, err := (&Client{BaseURL: ts.URL}).Call(context.Background(), "run", map[string]string{})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 404 || ae.Code != "not_found" || ae.Message != "no such host" {
		t.Fatalf("err = %#v", err)
	}
	if !strings.Contains(err.Error(), "no such host") {
		t.Errorf("message %q", err)
	}
}

// TestDetach launches a tiny helper process (this test binary re-executed)
// that serves /healthz, and verifies pid file, log and readiness wait.
func TestDetach(t *testing.T) {
	if os.Getenv("SSH_MCP_TEST_HELPER") == "serve" {
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	dir := t.TempDir()
	t.Setenv("SSH_MCP_TEST_HELPER", "serve")
	t.Setenv("SSH_MCP_TEST_ADDR", addr)
	exe, _ := os.Executable()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pid, err := Detach(ctx, DetachOptions{
		Exe: exe, Args: []string{"-test.run=^TestHelperServe$"}, URL: "http://" + addr, StateDir: dir, Wait: 15 * time.Second,
	})
	if err != nil {
		b, _ := os.ReadFile(filepath.Join(dir, "server.log"))
		t.Fatalf("Detach: %v\nlog: %s", err, b)
	}
	defer func() {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Signal(syscall.SIGTERM)
		}
	}()
	if got := ReadPID(dir); got != pid || pid == 0 {
		t.Errorf("pid file = %d, pid = %d", got, pid)
	}
	if err := (&Client{BaseURL: "http://" + addr}).Healthz(ctx); err != nil {
		t.Errorf("server not healthy: %v", err)
	}
}

func TestDetachChildExitsEarly(t *testing.T) {
	_, err := Detach(context.Background(), DetachOptions{
		Exe: "/usr/bin/false", URL: "http://127.0.0.1:1", StateDir: t.TempDir(), Wait: 5 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatalf("err = %v", err)
	}
}

// TestHelperServe is the child process body for TestDetach.
func TestHelperServe(t *testing.T) {
	if os.Getenv("SSH_MCP_TEST_HELPER") != "serve" {
		t.Skip("helper process only")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	srv := &http.Server{Addr: os.Getenv("SSH_MCP_TEST_ADDR"), Handler: mux}
	go func() {
		time.Sleep(60 * time.Second)
		os.Exit(0)
	}()
	_ = srv.ListenAndServe()
}
