package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// startMCP serves New(eng) over Streamable HTTP behind a bearer verifier that
// maps token "tok-a" to namespace "agent1".
func startMCP(t *testing.T, eng core.Engine, opts Options) string {
	t.Helper()
	srv := New(eng, opts)
	// JSONResponse must stay off: elicitation needs the SSE stream to reach the client.
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
	verify := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		if token != "tok-a" {
			return nil, auth.ErrInvalidToken
		}
		return NewTokenInfo("tok-a", core.Caller{Namespace: "agent1", MaxMode: "readonly"}), nil
	}
	ts := httptest.NewServer(auth.RequireBearerToken(verify, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(h))
	t.Cleanup(ts.Close)
	return ts.URL
}

type bearerRT struct{ tok string }

func (b bearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.tok)
	return http.DefaultTransport.RoundTrip(r)
}

func connect(t *testing.T, url string, copts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, copts)
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             url,
		HTTPClient:           &http.Client{Transport: bearerRT{"tok-a"}},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool %s: %v", name, err)
	}
	return res
}

func textOf(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) != 1 {
		t.Fatalf("want 1 content block, got %d", len(res.Content))
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content is %T", res.Content[0])
	}
	return tc.Text
}

func TestToolsListNamesAndBudget(t *testing.T) {
	cs := connect(t, startMCP(t, &fakeEngine{}, Options{}), nil)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
		if n := strings.Count(tl.Description, "\n"); n > 1 {
			t.Errorf("tool %s description has %d lines, want <= 2", tl.Name, n+1)
		}
		if len(tl.Description) > 140 {
			t.Errorf("tool %s description too long (%d)", tl.Name, len(tl.Description))
		}
	}
	want := []string{"cp", "forward", "fs", "job", "logs", "output", "overview", "policy", "run", "session", "wait"}
	if strings.Join(sorted(names), ",") != strings.Join(want, ",") {
		t.Fatalf("tools = %v, want %v", names, want)
	}
	b, _ := json.Marshal(res)
	// 7000: the wait tool (21 input properties) adds ~1KB on top of the 5.5KB of the other tools.
	// 8000: the logs tool (16 input properties, ~1.1KB) was added after wait.
	// 9200: cp and forward (hand-written schemas, ~1.1KB together).
	const budget = 9200
	t.Logf("tools/list size: %d bytes (budget %d)", len(b), budget)
	if len(b) > budget {
		t.Errorf("tools/list is %d bytes, budget %d", len(b), budget)
	}
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestRunReturnsSingleTextBlock(t *testing.T) {
	eng := &fakeEngine{runFn: func(r core.RunRequest) (*core.Response, error) {
		return &core.Response{Text: "prod s1\n[1 df] ok", Data: map[string]any{"n": 1}}, nil
	}}
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	// cmds mixes the string and object forms
	res := call(t, cs, "run", map[string]any{
		"host": "prod",
		"cmds": []any{"df -h", map[string]any{"cmd": "free -m", "id": "mem"}},
	})
	if res.IsError || textOf(t, res) != "prod s1\n[1 df] ok" {
		t.Fatalf("unexpected result %+v", res)
	}
	if res.StructuredContent != nil {
		t.Errorf("structuredContent must be absent by default, got %v", res.StructuredContent)
	}
	req := eng.runs[0]
	if req.Host != "prod" || len(req.Cmds) != 2 || req.Cmds[0].Cmd != "df -h" || req.Cmds[1].ID != "mem" {
		t.Errorf("engine got %+v", req)
	}
	c := eng.callers[0]
	if c.Namespace != "agent1" || c.Client != "mcp" || c.MaxMode != "readonly" {
		t.Errorf("caller = %+v", c)
	}
}

func TestStructuredOption(t *testing.T) {
	eng := &fakeEngine{runFn: func(core.RunRequest) (*core.Response, error) {
		return &core.Response{Text: "ok", Data: map[string]any{"exit": 0}}, nil
	}}
	cs := connect(t, startMCP(t, eng, Options{Structured: true}), nil)
	res := call(t, cs, "run", map[string]any{"host": "h", "cmds": []any{"true"}})
	m, ok := res.StructuredContent.(map[string]any)
	if !ok || m["exit"] == nil {
		t.Fatalf("structuredContent = %#v", res.StructuredContent)
	}
}

func TestEngineErrorBecomesIsError(t *testing.T) {
	eng := &fakeEngine{runFn: func(core.RunRequest) (*core.Response, error) {
		return nil, core.Errf(core.ErrNotFound, "unknown host %q", "nope")
	}}
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	res := call(t, cs, "run", map[string]any{"host": "nope", "cmds": []any{"id"}})
	if !res.IsError || textOf(t, res) != `unknown host "nope"` {
		t.Fatalf("got %+v / %q", res, textOf(t, res))
	}
}

func TestResponseIsErrorPropagates(t *testing.T) {
	eng := &fakeEngine{runFn: func(core.RunRequest) (*core.Response, error) {
		return &core.Response{Text: "denied: sed -i writes files", IsError: true}, nil
	}}
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	res := call(t, cs, "run", map[string]any{"host": "h", "cmds": []any{"sed -i x"}})
	if !res.IsError {
		t.Fatal("want IsError")
	}
}

func confirmEngine() *fakeEngine {
	return &fakeEngine{runFn: func(r core.RunRequest) (*core.Response, error) {
		if r.ConfirmToken == "" {
			return &core.Response{
				Text:    "denied: rm -rf /srv is destructive",
				Confirm: &core.ConfirmRequest{Token: "ct-1", Reason: "recursive delete", Command: "rm -rf /srv"},
			}, nil
		}
		if r.ConfirmToken != "ct-1" {
			return nil, core.Errf(core.ErrForbidden, "bad token")
		}
		return &core.Response{Text: "deleted"}, nil
	}}
}

func TestConfirmWithoutElicitationReturnsToken(t *testing.T) {
	eng := confirmEngine()
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	res := call(t, cs, "run", map[string]any{"host": "h", "cmds": []any{"rm -rf /srv"}})
	txt := textOf(t, res)
	if !res.IsError || !strings.Contains(txt, "ct-1") || !strings.Contains(txt, "confirm_token") {
		t.Fatalf("want text with confirm token, got %q (isError=%v)", txt, res.IsError)
	}
	// The agent retries with the token.
	res = call(t, cs, "run", map[string]any{"host": "h", "cmds": []any{"rm -rf /srv"}, "confirm_token": "ct-1"})
	if res.IsError || textOf(t, res) != "deleted" {
		t.Fatalf("retry result %q", textOf(t, res))
	}
}

func TestConfirmWithElicitation(t *testing.T) {
	tests := []struct {
		name    string
		action  string
		confirm bool
		want    string
		isErr   bool
		runs    int
	}{
		{"accept", "accept", true, "deleted", false, 2},
		{"accept but false", "accept", false, "declined", true, 1},
		{"decline", "decline", false, "declined", true, 1},
		{"cancel", "cancel", false, "declined", true, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			eng := confirmEngine()
			var msg string
			cs := connect(t, startMCP(t, eng, Options{}), &mcp.ClientOptions{
				ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
					msg = r.Params.Message
					return &mcp.ElicitResult{Action: tc.action, Content: map[string]any{"confirm": tc.confirm}}, nil
				},
			})
			res := call(t, cs, "run", map[string]any{"host": "h", "cmds": []any{"rm -rf /srv"}})
			if res.IsError != tc.isErr || !strings.Contains(textOf(t, res), tc.want) {
				t.Fatalf("got %q isError=%v", textOf(t, res), res.IsError)
			}
			if !strings.Contains(msg, "recursive delete") || !strings.Contains(msg, "rm -rf /srv") {
				t.Errorf("elicit message %q lacks reason/command", msg)
			}
			if len(eng.runs) != tc.runs {
				t.Errorf("engine runs = %d, want %d", len(eng.runs), tc.runs)
			}
			if tc.runs == 2 && eng.runs[1].ConfirmToken != "ct-1" {
				t.Errorf("retry did not carry token: %+v", eng.runs[1])
			}
		})
	}
}

func TestResources(t *testing.T) {
	eng := &fakeEngine{
		sessionFn: func(r core.SessionRequest) (*core.Response, error) {
			return &core.Response{Text: "S:" + r.Action}, nil
		},
		outputFn: func(r core.OutputRequest) (*core.Response, error) {
			if r.ID == "o404" {
				return nil, core.Errf(core.ErrNotFound, "no such output")
			}
			return &core.Response{Text: "body of " + r.ID}, nil
		},
	}
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	ctx := context.Background()

	read := func(uri string) (string, error) {
		r, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		if err != nil {
			return "", err
		}
		return r.Contents[0].Text, nil
	}
	for uri, want := range map[string]string{
		"sshmcp://hosts":      "S:hosts",
		"sshmcp://sessions":   "S:list",
		"sshmcp://output/o12": "body of o12",
	} {
		got, err := read(uri)
		if err != nil || got != want {
			t.Errorf("read %s = %q, %v; want %q", uri, got, err, want)
		}
	}
	if _, err := read("sshmcp://output/o404"); err == nil {
		t.Error("missing output must be an error")
	}
	if eng.outputs[0].ID != "o12" {
		t.Errorf("output request %+v", eng.outputs[0])
	}
	if eng.callers[0].Namespace != "agent1" {
		t.Errorf("resource caller = %+v", eng.callers[0])
	}

	rl, err := cs.ListResources(ctx, nil)
	if err != nil || len(rl.Resources) != 2 {
		t.Fatalf("resources/list = %+v, %v", rl, err)
	}
	tl, err := cs.ListResourceTemplates(ctx, nil)
	if err != nil || len(tl.ResourceTemplates) != 1 || tl.ResourceTemplates[0].URITemplate != "sshmcp://output/{id}" {
		t.Fatalf("templates = %+v, %v", tl, err)
	}
}

func TestOtherToolsRouteToEngine(t *testing.T) {
	eng := &fakeEngine{}
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	for tool, args := range map[string]map[string]any{
		"output":   {"id": "o1"},
		"job":      {"action": "list"},
		"fs":       {"action": "ls", "host": "h", "path": "/"},
		"overview": {"host": "h"},
		"session":  {"action": "hosts"},
		"policy":   {"cmd": "ls"},
	} {
		res := call(t, cs, tool, args)
		if res.IsError || textOf(t, res) != map[string]string{
			"output": "out o1", "job": "job", "fs": "fs", "overview": "overview", "session": "session hosts", "policy": "policy",
		}[tool] {
			t.Errorf("%s -> %q (err=%v)", tool, textOf(t, res), res.IsError)
		}
	}
}

func TestUnauthenticatedRejected(t *testing.T) {
	url := startMCP(t, &fakeEngine{}, Options{})
	c := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: url, DisableStandaloneSSE: true, MaxRetries: -1}, nil); err == nil {
		t.Fatal("connect without a token must fail")
	}
}
