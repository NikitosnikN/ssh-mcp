package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const tokensYAML = `
- {token: "tok-agent1", namespace: "agent1", hosts: [prod], max_mode: readonly}
- {token: "tok-admin", namespace: "admin"}
`

func writeTokens(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tokens")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func newTestServer(t *testing.T, eng core.Engine, mut func(*config.Config)) (*Server, *httptest.Server) {
	t.Helper()
	cfg := config.Default()
	if mut != nil {
		mut(cfg)
	}
	s, err := New(cfg, eng)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

func withTokens(t *testing.T) func(*config.Config) {
	p := writeTokens(t, tokensYAML)
	return func(c *config.Config) { c.HTTP.TokensFile = p }
}

func do(t *testing.T, method, url, tok, body string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestRESTEndpoints(t *testing.T) {
	bodies := map[string]string{
		"run":      `{"host":"prod","cmds":["df -h",{"cmd":"free","id":"m"}],"parallel":true}`,
		"output":   `{"id":"o1","grep":"err"}`,
		"job":      `{"action":"read","id":"j1"}`,
		"fs":       `{"action":"ls","host":"prod","path":"/"}`,
		"overview": `{"host":"prod"}`,
		"session":  `{"action":"hosts"}`,
		"policy":   `{"cmd":"ls"}`,
		"wait":     `{"host":"prod","for":[{"port":8080},{"http":"http://x/h","status":200}],"any":true,"timeout":"30s"}`,
	}
	eng := &fakeEngine{}
	_, ts := newTestServer(t, eng, nil)
	for name, body := range bodies {
		code, out, hdr := do(t, http.MethodPost, ts.URL+"/api/v1/"+name, "", body)
		if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
			t.Errorf("%s: code=%d ct=%q body=%s", name, code, hdr.Get("Content-Type"), out)
			continue
		}
		var resp core.Response
		if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Text != name+" ok" || resp.Data == nil {
			t.Errorf("%s: response %s (%v)", name, out, err)
		}
		c, _ := eng.snapshot()
		if c.Client != "cli" || c.Namespace != "" {
			t.Errorf("%s: caller %+v", name, c)
		}
	}
	// request bodies reach the engine decoded
	do(t, http.MethodPost, ts.URL+"/api/v1/run", "", bodies["run"])
	_, last := eng.snapshot()
	r := last.(core.RunRequest)
	if r.Host != "prod" || !r.Parallel || len(r.Cmds) != 2 || r.Cmds[1].ID != "m" {
		t.Errorf("decoded request %+v", r)
	}
}

func TestRESTErrorMapping(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"bad request", core.Errf(core.ErrBadRequest, "nope"), 400, "bad_request"},
		{"not found", core.Errf(core.ErrNotFound, "no host"), 404, "not_found"},
		{"forbidden", core.Errf(core.ErrForbidden, "denied"), 403, "forbidden"},
		{"internal", core.Errf(core.ErrInternal, "boom"), 500, "internal"},
		{"unknown code", &core.Error{Code: "weird", Msg: "x"}, 500, "internal"},
		{"plain error", errors.New("kaput"), 500, "internal"},
		{"wrapped", errors.Join(errors.New("ctx"), core.Errf(core.ErrNotFound, "gone")), 404, "not_found"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, ts := newTestServer(t, &fakeEngine{err: tc.err}, nil)
			code, out, _ := do(t, http.MethodPost, ts.URL+"/api/v1/run", "", `{"cmds":["x"]}`)
			if code != tc.status {
				t.Fatalf("status %d, want %d (%s)", code, tc.status, out)
			}
			var b struct {
				Error struct{ Code, Message string }
			}
			if err := json.Unmarshal([]byte(out), &b); err != nil || b.Error.Code != tc.code || b.Error.Message == "" {
				t.Errorf("body %s (%v)", out, err)
			}
		})
	}
}

func TestRESTBadInput(t *testing.T) {
	_, ts := newTestServer(t, &fakeEngine{}, nil)
	tests := []struct {
		name, method, path, body string
		status                   int
	}{
		{"malformed json", "POST", "/api/v1/run", `{"cmds":`, 400},
		{"unknown field", "POST", "/api/v1/run", `{"cmdz":["x"]}`, 400},
		{"trailing data", "POST", "/api/v1/output", `{"id":"o1"} {}`, 400},
		{"wrong cmds type", "POST", "/api/v1/run", `{"cmds":[1]}`, 400},
		{"GET not allowed", "GET", "/api/v1/run", ``, 405},
		{"unknown endpoint", "POST", "/api/v1/nope", `{}`, 404},
		{"empty body ok", "POST", "/api/v1/session", ``, 200},
	}
	for _, tc := range tests {
		code, out, _ := do(t, tc.method, ts.URL+tc.path, "", tc.body)
		if code != tc.status {
			t.Errorf("%s: %d want %d (%s)", tc.name, code, tc.status, out)
		}
	}
}

func TestAuth(t *testing.T) {
	eng := &fakeEngine{}
	s, ts := newTestServer(t, eng, withTokens(t))
	if !s.Authenticated() {
		t.Fatal("expected authenticated server")
	}
	tests := []struct {
		name, tok string
		status    int
	}{
		{"no token", "", 401},
		{"wrong token", "nope", 401},
		{"prefix of token", "tok-agent", 401},
		{"valid", "tok-agent1", 200},
	}
	for _, tc := range tests {
		code, _, hdr := do(t, "POST", ts.URL+"/api/v1/run", tc.tok, `{"cmds":["x"]}`)
		if code != tc.status {
			t.Errorf("rest %s: %d want %d", tc.name, code, tc.status)
		}
		if tc.status == 401 && hdr.Get("WWW-Authenticate") == "" {
			t.Errorf("rest %s: missing WWW-Authenticate", tc.name)
		}
	}
	c, _ := eng.snapshot()
	want := core.Caller{Namespace: "agent1", Client: "cli", MaxMode: "readonly", Hosts: []string{"prod"}}
	if c.Namespace != want.Namespace || c.Client != want.Client || c.MaxMode != want.MaxMode || len(c.Hosts) != 1 || c.Hosts[0] != "prod" {
		t.Errorf("caller %+v, want %+v", c, want)
	}
	// /healthz stays open; /metrics needs a token
	if code, _, _ := do(t, "GET", ts.URL+"/healthz", "", ""); code != 200 {
		t.Errorf("healthz = %d", code)
	}
	if code, _, _ := do(t, "GET", ts.URL+"/metrics", "", ""); code != 401 {
		t.Errorf("metrics without token = %d", code)
	}
	if code, _, _ := do(t, "GET", ts.URL+"/metrics", "tok-admin", ""); code != 200 {
		t.Errorf("metrics with token = %d", code)
	}
	// /mcp requires a token too
	if code, _, _ := do(t, "POST", ts.URL+"/mcp", "", `{}`); code != 401 {
		t.Errorf("mcp without token = %d", code)
	}
}

func TestListenRules(t *testing.T) {
	tokens := writeTokens(t, tokensYAML)
	tests := []struct {
		name   string
		listen string
		cert   string
		key    string
		tokens string
		ok     bool
	}{
		{"loopback no auth", "127.0.0.1:7422", "", "", "", true},
		{"ipv6 loopback", "[::1]:7422", "", "", "", true},
		{"localhost", "localhost:7422", "", "", "", true},
		{"default listen", "", "", "", "", true},
		{"all interfaces no auth", "0.0.0.0:7422", "", "", "", false},
		{"bare port binds all", ":7422", "", "", "", false},
		{"external no tls", "10.0.0.5:7422", "", "", tokens, false},
		{"external tls no tokens", "10.0.0.5:7422", "c.pem", "k.pem", "", false},
		{"external tls + tokens", "10.0.0.5:7422", "c.pem", "k.pem", tokens, true},
		{"cert without key", "127.0.0.1:7422", "c.pem", "", "", false},
		{"loopback with tokens", "127.0.0.1:7422", "", "", tokens, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.HTTP = config.HTTP{Listen: tc.listen, TLSCert: tc.cert, TLSKey: tc.key, TokensFile: tc.tokens}
			_, err := New(cfg, &fakeEngine{})
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestLoadTokensErrors(t *testing.T) {
	tests := map[string]string{
		"empty file":   ``,
		"empty list":   `[]`,
		"empty token":  `- {token: "", namespace: a}`,
		"duplicate":    "- {token: a}\n- {token: a}",
		"bad max_mode": `- {token: a, max_mode: root}`,
		"not a list":   `token: a`,
		"invalid yaml": `- {token`,
	}
	for name, content := range tests {
		if _, err := LoadTokens(writeTokens(t, content)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := LoadTokens(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing file must fail")
	}
	cfg := config.Default()
	cfg.HTTP.TokensFile = writeTokens(t, ``)
	if _, err := New(cfg, &fakeEngine{}); err == nil {
		t.Error("an unusable tokens file must not silently disable auth")
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:1": true, "127.5.5.5:1": true, "[::1]:1": true, "localhost:1": true,
		"0.0.0.0:1": false, ":1": false, "[::]:1": false, "192.168.1.2:1": false, "example.com:1": false, "garbage": false,
	} {
		if got := IsLoopbackAddr(addr); got != want {
			t.Errorf("IsLoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestHealthz(t *testing.T) {
	_, ts := newTestServer(t, &fakeEngine{}, nil)
	code, body, _ := do(t, "GET", ts.URL+"/healthz", "", "")
	if code != 200 || strings.TrimSpace(body) != "ok" {
		t.Fatalf("healthz = %d %q", code, body)
	}
}

func TestMetrics(t *testing.T) {
	eng := &metricEngine{}
	_, ts := newTestServer(t, eng, nil)
	do(t, "POST", ts.URL+"/api/v1/run", "", `{"cmds":["x"]}`)
	do(t, "POST", ts.URL+"/api/v1/run", "", `{bad`)
	do(t, "GET", ts.URL+"/healthz", "", "")
	code, body, hdr := do(t, "GET", ts.URL+"/metrics", "", "")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") {
		t.Fatalf("metrics = %d %q", code, hdr.Get("Content-Type"))
	}
	for _, want := range []string{
		"# TYPE ssh_mcp_http_requests_total counter",
		`ssh_mcp_http_requests_total{endpoint="run",code="200"} 1`,
		`ssh_mcp_http_requests_total{endpoint="run",code="400"} 1`,
		`ssh_mcp_http_requests_total{endpoint="healthz",code="200"} 1`,
		"ssh_mcp_http_requests_in_flight 1",
		`ssh_mcp_http_request_duration_seconds_count{endpoint="run"} 2`,
		"# TYPE ssh_mcp_ssh_connections gauge",
		`ssh_mcp_ssh_connections{host="prod"} 2`,
		`ssh_mcp_ssh_connections{host="stg"} 1`,
		"# TYPE ssh_mcp_policy_denials_total counter",
		"ssh_mcp_policy_denials_total 7",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q\n%s", want, body)
		}
	}
	if n := strings.Count(body, "# TYPE ssh_mcp_ssh_connections"); n != 1 {
		t.Errorf("TYPE line repeated %d times", n)
	}
}

func TestMetricsCountAuthFailures(t *testing.T) {
	_, ts := newTestServer(t, &fakeEngine{}, withTokens(t))
	do(t, "POST", ts.URL+"/api/v1/run", "bad", `{}`)
	_, body, _ := do(t, "GET", ts.URL+"/metrics", "tok-admin", "")
	if !strings.Contains(body, "ssh_mcp_auth_failures_total 1") ||
		!strings.Contains(body, `ssh_mcp_http_requests_total{endpoint="run",code="401"} 1`) {
		t.Errorf("auth failure not counted:\n%s", body)
	}
}

func bearerClient(tok string) *http.Client {
	return &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer "+tok)
		return http.DefaultTransport.RoundTrip(r)
	})}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMCPEndToEnd(t *testing.T) {
	eng := &fakeEngine{}
	_, ts := newTestServer(t, eng, withTokens(t))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil)

	// wrong token: connect fails
	if _, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: ts.URL + "/mcp", HTTPClient: bearerClient("nope"), DisableStandaloneSSE: true, MaxRetries: -1,
	}, nil); err == nil {
		t.Fatal("connect with a bad token must fail")
	}

	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: ts.URL + "/mcp", HTTPClient: bearerClient("tok-agent1"), DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer cs.Close()
	tools, err := cs.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 11 {
		t.Fatalf("tools = %v, %v", tools, err)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "run", Arguments: map[string]any{"host": "prod", "cmds": []any{"id"}}})
	if err != nil || res.IsError {
		t.Fatalf("call: %v %+v", err, res)
	}
	if tc := res.Content[0].(*mcp.TextContent); tc.Text != "run ok" {
		t.Errorf("text = %q", tc.Text)
	}
	c, _ := eng.snapshot()
	if c.Namespace != "agent1" || c.Client != "mcp" || c.MaxMode != "readonly" || len(c.Hosts) != 1 {
		t.Errorf("mcp caller = %+v", c)
	}
}

func TestMCPUnauthenticatedLoopback(t *testing.T) {
	eng := &fakeEngine{}
	_, ts := newTestServer(t, eng, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "overview", Arguments: map[string]any{"host": "h"}}); err != nil {
		t.Fatal(err)
	}
	if c, _ := eng.snapshot(); c.Client != "mcp" || c.Namespace != "" {
		t.Errorf("caller %+v", c)
	}
}

func TestGracefulShutdown(t *testing.T) {
	cfg := config.Default()
	cfg.HTTP.Listen = "127.0.0.1:0"
	s, err := New(cfg, &fakeEngine{})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	url := "http://" + ln.Addr().String() + "/healthz"
	var code int
	for i := 0; i < 50; i++ {
		if resp, err := http.Get(url); err == nil {
			code = resp.StatusCode
			resp.Body.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code != 200 {
		t.Fatalf("healthz = %d", code)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not shut down")
	}
	if _, err := http.Get(url); err == nil {
		t.Error("server still accepting connections")
	}
}

func TestListenAndServeBadAddr(t *testing.T) {
	cfg := config.Default()
	cfg.HTTP.Listen = "127.0.0.1:99999"
	s, err := New(cfg, &fakeEngine{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ListenAndServe(context.Background()); err == nil {
		t.Fatal("expected listen error")
	}
}
