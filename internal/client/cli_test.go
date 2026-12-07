package client

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

type recorded struct {
	endpoint string
	body     map[string]any
	auth     string
}

// fakeAPI is an httptest REST server recording requests and answering with a
// per-endpoint handler.
type fakeAPI struct {
	*httptest.Server
	mu    sync.Mutex
	reqs  []recorded
	reply func(endpoint string, body map[string]any, n int) (int, any)
}

func newFakeAPI(t *testing.T, reply func(string, map[string]any, int) (int, any)) *fakeAPI {
	t.Helper()
	f := &fakeAPI{reply: reply}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		ep := strings.TrimPrefix(r.URL.Path, "/api/v1/")
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &body); err != nil {
			t.Errorf("bad body %q: %v", b, err)
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, recorded{ep, body, r.Header.Get("Authorization")})
		n := len(f.reqs)
		f.mu.Unlock()
		code, resp := 200, any(core.Response{Text: ep + " done"})
		if f.reply != nil {
			code, resp = f.reply(ep, body, n)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeAPI) last(t *testing.T) recorded {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) == 0 {
		t.Fatal("no request reached the server")
	}
	return f.reqs[len(f.reqs)-1]
}

type result struct {
	code     int
	out, err string
}

func runCLI(t *testing.T, f *fakeAPI, env map[string]string, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	if env == nil {
		env = map[string]string{}
	}
	if f != nil {
		env["SSH_MCP_URL"] = f.URL
	}
	c := &CLI{
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb,
		Getenv:     func(k string) string { return env[k] },
		IsTerminal: func() bool { return false },
		Version:    "9.9",
	}
	code := c.Run(context.Background(), args)
	return result{code, out.String(), errb.String()}
}

func TestRunMapsToRequestBody(t *testing.T) {
	tests := []struct {
		name string
		args []string
		env  map[string]string
		want map[string]any
	}{
		{
			"flags after positionals",
			[]string{"run", "prod", "df -h", "free -m", "-p", "--fail-fast", "--ro", "-t", "30s", "--cwd", "/srv", "--quiet", "--bg", "--since-last", "--max-lines", "20"},
			nil,
			map[string]any{"host": "prod", "cmds": []any{"df -h", "free -m"}, "parallel": true, "on_error": "fail_fast", "readonly": true,
				"timeout": "30s", "cwd": "/srv", "quiet": true, "background": true, "since_last": true, "max_lines": float64(20)},
		},
		{
			"flags before and between",
			[]string{"run", "-p", "prod", "uptime", "--env", "A=1", "--env", "B=x=y", "id"},
			nil,
			map[string]any{"host": "prod", "cmds": []any{"uptime", "id"}, "parallel": true, "env": map[string]any{"A": "1", "B": "x=y"}},
		},
		{
			"session flag, no host",
			[]string{"run", "-s", "s7", "ls"},
			nil,
			map[string]any{"session": "s7", "cmds": []any{"ls"}},
		},
		{
			"session from env",
			[]string{"run", "ls", "-t", "5s"},
			map[string]string{"SSH_MCP_SESSION": "s3"},
			map[string]any{"session": "s3", "cmds": []any{"ls"}, "timeout": "5s"},
		},
		{
			"double dash keeps dash commands",
			[]string{"run", "prod", "--", "-weird-cmd"},
			nil,
			map[string]any{"host": "prod", "cmds": []any{"-weird-cmd"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t, nil)
			r := runCLI(t, f, tc.env, "", tc.args...)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			got := f.last(t)
			if got.endpoint != "run" {
				t.Fatalf("endpoint %q", got.endpoint)
			}
			wantJSON, _ := json.Marshal(tc.want)
			gotJSON, _ := json.Marshal(got.body)
			if string(wantJSON) != string(gotJSON) {
				t.Errorf("body\n got %s\nwant %s", gotJSON, wantJSON)
			}
			if r.out != "run done\n" {
				t.Errorf("stdout %q", r.out)
			}
		})
	}
}

func TestOtherCommandsMapToRequests(t *testing.T) {
	tests := []struct {
		name  string
		stdin string
		args  []string
		ep    string
		want  string // JSON
	}{
		{"out", "", []string{"out", "o12", "--grep", "err|fail", "-C", "2", "--lines", "10-20", "--jq", ".x", "--stream", "both"},
			"output", `{"id":"o12","grep":"err|fail","context":2,"lines":"10-20","jq":".x","stream":"both"}`},
		{"out flag first", "", []string{"out", "--grep", "x", "o1"}, "output", `{"id":"o1","grep":"x"}`},
		{"job read", "", []string{"job", "j3", "read"}, "job", `{"action":"read","id":"j3"}`},
		{"job wait timeout after", "", []string{"job", "j3", "wait", "--timeout", "10s"}, "job", `{"action":"wait","id":"j3","timeout":"10s"}`},
		{"job kill", "", []string{"job", "j3", "kill"}, "job", `{"action":"kill","id":"j3"}`},
		{"jobs", "", []string{"jobs", "-s", "s1"}, "job", `{"action":"list","session":"s1"}`},
		{"overview", "", []string{"overview", "prod"}, "overview", `{"host":"prod"}`},
		{"sessions", "", []string{"sessions"}, "session", `{"action":"list"}`},
		{"hosts", "", []string{"hosts"}, "session", `{"action":"hosts"}`},
		{"session open ro", "", []string{"session", "open", "prod", "--ro"}, "session", `{"action":"open","host":"prod","mode":"readonly"}`},
		{"session open", "", []string{"session", "open", "prod"}, "session", `{"action":"open","host":"prod"}`},
		{"session close", "", []string{"session", "close", "s1"}, "session", `{"action":"close","session":"s1"}`},
		{"session set", "", []string{"session", "set", "s1", "--standard", "--cwd", "/tmp", "--env", "K=V", "--env", "X="},
			"session", `{"action":"set","session":"s1","mode":"standard","cwd":"/tmp","env":{"K":"V","X":""}}`},
		{"policy check", "", []string{"policy", "check", "find / -delete", "--mode", "readonly", "--sandbox"},
			"policy", `{"action":"check","cmd":"find / -delete","mode":"readonly","sandbox":true}`},
		{"policy show", "", []string{"policy", "show", "network"}, "policy", `{"action":"show","category":"network"}`},
		{"policy show all", "", []string{"policy", "show"}, "policy", `{"action":"show"}`},
		{"fs read", "", []string{"fs", "prod", "read", "/etc/hosts", "--lines", "1-5"}, "fs", `{"action":"read","host":"prod","path":"/etc/hosts","lines":"1-5"}`},
		{"fs ls", "", []string{"fs", "prod", "ls", "/var"}, "fs", `{"action":"ls","host":"prod","path":"/var"}`},
		{"fs stat", "", []string{"fs", "prod", "stat", "/a", "/b"}, "fs", `{"action":"stat","host":"prod","paths":["/a","/b"]}`},
		{"fs write stdin", "hello\nworld\n", []string{"fs", "prod", "write", "/tmp/f", "--mode", "0600"},
			"fs", `{"action":"write","host":"prod","path":"/tmp/f","content":"hello\nworld\n","mode":"0600"}`},
		{"fs with session", "", []string{"fs", "-s", "s2", "read", "/x"}, "fs", `{"action":"read","session":"s2","path":"/x"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t, nil)
			r := runCLI(t, f, nil, tc.stdin, tc.args...)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			got := f.last(t)
			gotJSON, _ := json.Marshal(got.body)
			if got.endpoint != tc.ep {
				t.Errorf("endpoint %q, want %q", got.endpoint, tc.ep)
			}
			if !jsonEqual(t, string(gotJSON), tc.want) {
				t.Errorf("body\n got %s\nwant %s", gotJSON, tc.want)
			}
		})
	}
}

func jsonEqual(t *testing.T, a, b string) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		return false
	}
	ja, _ := json.Marshal(x)
	jb, _ := json.Marshal(y)
	return string(ja) == string(jb)
}

func TestTokenSentAsBearer(t *testing.T) {
	f := newFakeAPI(t, nil)
	runCLI(t, f, map[string]string{"SSH_MCP_TOKEN": "sekret"}, "", "hosts")
	if got := f.last(t).auth; got != "Bearer sekret" {
		t.Errorf("auth header %q", got)
	}
}

func TestURLFlagOverridesEnv(t *testing.T) {
	f := newFakeAPI(t, nil)
	r := runCLI(t, nil, map[string]string{"SSH_MCP_URL": "http://127.0.0.1:1"}, "", "--url", f.URL, "hosts")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	r = runCLI(t, nil, map[string]string{"SSH_MCP_URL": "http://127.0.0.1:1", "SSH_MCP_NO_AUTOSTART": "1"}, "", "hosts", "--url", f.URL)
	if r.code != 0 {
		t.Fatalf("--url after command: exit %d: %s", r.code, r.err)
	}
}

func TestJSONOutput(t *testing.T) {
	f := newFakeAPI(t, func(string, map[string]any, int) (int, any) {
		return 200, core.Response{Text: "hi", Data: map[string]any{"k": 1}}
	})
	r := runCLI(t, f, nil, "", "hosts", "--json")
	var resp core.Response
	if err := json.Unmarshal([]byte(r.out), &resp); err != nil || resp.Text != "hi" || resp.Data == nil {
		t.Errorf("json out %q (%v)", r.out, err)
	}
}

func TestExitCodes(t *testing.T) {
	apiErr := func(status int, code, msg string) func(string, map[string]any, int) (int, any) {
		return func(string, map[string]any, int) (int, any) {
			return status, map[string]any{"error": map[string]any{"code": code, "message": msg}}
		}
	}
	tests := []struct {
		name  string
		reply func(string, map[string]any, int) (int, any)
		args  []string
		code  int
		errIn string
	}{
		{"ok", nil, []string{"hosts"}, 0, ""},
		{"IsError response", func(string, map[string]any, int) (int, any) {
			return 200, core.Response{Text: "exit=2", IsError: true}
		}, []string{"run", "h", "false"}, 1, ""},
		{"Failed response", func(string, map[string]any, int) (int, any) {
			return 200, core.Response{Text: "[1 false] exit=1", Failed: true}
		}, []string{"run", "h", "false"}, 1, ""},
		{"api 404", apiErr(404, "not_found", "unknown host"), []string{"run", "nope", "id"}, 1, "unknown host"},
		{"api 403", apiErr(403, "forbidden", "denied"), []string{"run", "h", "id"}, 1, "denied"},
		{"api 401 plain", func(string, map[string]any, int) (int, any) { return 401, map[string]any{} }, []string{"hosts"}, 1, ""},
		{"no args", nil, nil, 2, "usage"},
		{"unknown command", nil, []string{"frobnicate"}, 2, "unknown command"},
		{"run without cmds", nil, []string{"run", "prod"}, 2, "command required"},
		{"run without host", nil, []string{"run"}, 2, "host"},
		{"unknown flag", nil, []string{"run", "prod", "id", "--nope"}, 2, "nope"},
		{"bad env", nil, []string{"run", "prod", "id", "--env", "oops"}, 2, "K=V"},
		{"out without id", nil, []string{"out"}, 2, "id"},
		{"job bad action", nil, []string{"job", "j1", "dance"}, 2, "action"},
		{"session ro+standard", nil, []string{"session", "open", "h", "--ro", "--standard"}, 2, "exclusive"},
		{"session set nothing", nil, []string{"session", "set", "s1"}, 2, "needs"},
		{"fs unknown action", nil, []string{"fs", "prod", "mv", "x"}, 2, "read|ls"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t, tc.reply)
			r := runCLI(t, f, nil, "", tc.args...)
			if r.code != tc.code {
				t.Fatalf("exit %d, want %d (stderr %q)", r.code, tc.code, r.err)
			}
			if !strings.Contains(r.err, tc.errIn) {
				t.Errorf("stderr %q lacks %q", r.err, tc.errIn)
			}
		})
	}
}

func TestTransportErrorExit2NoAutostart(t *testing.T) {
	started := false
	var out, errb bytes.Buffer
	c := &CLI{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
		Getenv: func(k string) string {
			return map[string]string{"SSH_MCP_URL": "http://127.0.0.1:1", "SSH_MCP_NO_AUTOSTART": "1"}[k]
		},
		IsTerminal: func() bool { return false },
		Start:      func(context.Context, string) error { started = true; return nil },
	}
	if code := c.Run(context.Background(), []string{"hosts"}); code != ExitUsage {
		t.Errorf("exit %d, want 2", code)
	}
	if started {
		t.Error("autostart ran despite SSH_MCP_NO_AUTOSTART=1")
	}
}

func TestAutostartRetries(t *testing.T) {
	// A closed port gives ECONNREFUSED; Start brings up a real server on it.
	ln := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(core.Response{Text: "after autostart"})
	}))
	addr := ln.Listener.Addr().String()
	_ = ln.Listener.Close() // port is now refusing connections

	var started int
	var out, errb bytes.Buffer
	c := &CLI{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
		Getenv:     func(k string) string { return map[string]string{"SSH_MCP_URL": "http://" + addr}[k] },
		IsTerminal: func() bool { return false },
		Start: func(context.Context, string) error {
			started++
			srv := httptest.NewUnstartedServer(ln.Config.Handler)
			l, err := newListener(addr)
			if err != nil {
				return err
			}
			srv.Listener = l
			srv.Start()
			t.Cleanup(srv.Close)
			return nil
		},
	}
	if code := c.Run(context.Background(), []string{"hosts"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if started != 1 || !strings.Contains(out.String(), "after autostart") {
		t.Errorf("started=%d out=%q", started, out.String())
	}
}

func TestConfirmFlow(t *testing.T) {
	confirmReply := func(ep string, body map[string]any, n int) (int, any) {
		if tok, _ := body["confirm_token"].(string); tok == "ct-9" {
			return 200, core.Response{Text: "deleted"}
		}
		return 200, core.Response{Text: "denied: rm -rf", Confirm: &core.ConfirmRequest{Token: "ct-9", Reason: "recursive delete", Command: "rm -rf /srv"}}
	}
	t.Run("--yes retries with token", func(t *testing.T) {
		f := newFakeAPI(t, confirmReply)
		r := runCLI(t, f, nil, "", "run", "prod", "rm -rf /srv", "--yes")
		if r.code != 0 || r.out != "deleted\n" {
			t.Fatalf("exit %d out %q err %q", r.code, r.out, r.err)
		}
		if len(f.reqs) != 2 || f.reqs[1].body["confirm_token"] != "ct-9" {
			t.Errorf("requests: %+v", f.reqs)
		}
	})
	t.Run("no tty and no --yes fails", func(t *testing.T) {
		f := newFakeAPI(t, confirmReply)
		r := runCLI(t, f, nil, "", "run", "prod", "rm -rf /srv")
		if r.code != 1 || len(f.reqs) != 1 || !strings.Contains(r.err, "--yes") || !strings.Contains(r.out, "denied") {
			t.Fatalf("exit %d reqs %d out %q err %q", r.code, len(f.reqs), r.out, r.err)
		}
	})
	for _, tc := range []struct {
		answer string
		code   int
		reqs   int
	}{{"y\n", 0, 2}, {"yes\n", 0, 2}, {"n\n", 1, 1}, {"\n", 1, 1}} {
		t.Run("prompt "+strings.TrimSpace(tc.answer), func(t *testing.T) {
			f := newFakeAPI(t, confirmReply)
			var out, errb bytes.Buffer
			c := &CLI{
				Stdin: strings.NewReader(tc.answer), Stdout: &out, Stderr: &errb,
				Getenv:     func(k string) string { return map[string]string{"SSH_MCP_URL": f.URL}[k] },
				IsTerminal: func() bool { return true },
			}
			code := c.Run(context.Background(), []string{"run", "prod", "rm -rf /srv"})
			if code != tc.code || len(f.reqs) != tc.reqs {
				t.Fatalf("exit %d reqs %d (err %q)", code, len(f.reqs), errb.String())
			}
			if !strings.Contains(errb.String(), "Run anyway? [y/N]") {
				t.Errorf("prompt missing on stderr: %q", errb.String())
			}
		})
	}
}

func TestTrustStub(t *testing.T) {
	old := TrustFunc
	t.Cleanup(func() { TrustFunc = old })

	TrustFunc = nil
	if r := runCLI(t, nil, nil, "", "trust", "prod"); r.code != 1 || !strings.Contains(r.err, "not implemented") {
		t.Errorf("nil TrustFunc: %+v", r)
	}
	var got string
	TrustFunc = func(_ context.Context, h string) error { got = h; return nil }
	if r := runCLI(t, nil, nil, "", "trust", "prod"); r.code != 0 || got != "prod" {
		t.Errorf("wired TrustFunc: %+v host=%q", r, got)
	}
	TrustFunc = func(context.Context, string) error { return ErrNotImplemented }
	if r := runCLI(t, nil, nil, "", "trust", "prod"); r.code != 1 || !strings.Contains(r.err, "not implemented") {
		t.Errorf("ErrNotImplemented: %+v", r)
	}
	if r := runCLI(t, nil, nil, "", "trust"); r.code != 2 {
		t.Errorf("missing host: %+v", r)
	}
}

func TestVersionHelpServe(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"-v"}} {
		if r := runCLI(t, nil, nil, "", args...); r.out != "ssh-mcp 9.9\n" || r.code != 0 {
			t.Errorf("%v: %+v", args, r)
		}
	}
	for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}} {
		if r := runCLI(t, nil, nil, "", args...); r.code != 0 || !strings.Contains(r.out, "COMMANDS:") {
			t.Errorf("%v: %+v", args, r)
		}
	}
	for _, cmd := range []string{"run", "out", "job", "jobs", "overview", "sessions", "session", "hosts", "policy", "fs", "trust"} {
		r := runCLI(t, nil, nil, "", cmd, "-h")
		if r.code != 0 || !strings.Contains(r.out, "ssh-mcp "+cmd) {
			t.Errorf("%s -h: %+v", cmd, r)
		}
	}
	var gotArgs []string
	var out, errb bytes.Buffer
	c := &CLI{Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" },
		Serve: func(_ context.Context, a []string) int { gotArgs = a; return 0 }}
	if code := c.Run(context.Background(), []string{"serve", "--listen", ":1", "--detach"}); code != 0 ||
		strings.Join(gotArgs, " ") != "--listen :1 --detach" {
		t.Errorf("serve dispatch: code %d args %v", code, gotArgs)
	}
}

// urfave/cli v3 accepts flags before, between and after positionals and
// treats everything after a lone "--" as positional.
func TestInterspersedFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		cmds []any
		want map[string]any // subset of the request body
	}{
		{"flag after", []string{"run", "prod", "a", "b", "-t", "5s"}, []any{"a", "b"}, map[string]any{"timeout": "5s"}},
		{"flag between", []string{"run", "prod", "a", "-p", "b"}, []any{"a", "b"}, map[string]any{"parallel": true}},
		{"flag before", []string{"run", "-t", "5s", "prod", "a", "b"}, []any{"a", "b"}, map[string]any{"timeout": "5s"}},
		{"equals form", []string{"run", "prod", "a", "-t=7s", "-p"}, []any{"a"}, map[string]any{"timeout": "7s", "parallel": true}},
		{"double dash", []string{"run", "prod", "a", "--", "-p"}, []any{"a", "-p"}, map[string]any{"parallel": nil}},
		{"double dash first", []string{"run", "-p", "prod", "--", "-t"}, []any{"-t"}, map[string]any{"parallel": true}},
		{"global flag after command", []string{"run", "prod", "a", "-s", "s9"}, []any{"prod", "a"}, map[string]any{"session": "s9"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t, nil)
			r := runCLI(t, f, nil, "", tc.args...)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			body := f.last(t).body
			got, _ := json.Marshal(body["cmds"])
			want, _ := json.Marshal(tc.cmds)
			if string(got) != string(want) {
				t.Errorf("cmds %s, want %s", got, want)
			}
			for k, v := range tc.want {
				if body[k] != v {
					t.Errorf("body[%q] = %v, want %v", k, body[k], v)
				}
			}
		})
	}
}

func TestFlagsFromEnvAndToken(t *testing.T) {
	f := newFakeAPI(t, nil)
	r := runCLI(t, f, map[string]string{"SSH_MCP_TOKEN": "env-tok"}, "", "hosts", "--token", "flag-tok")
	if r.code != 0 || f.last(t).auth != "Bearer flag-tok" {
		t.Errorf("flag token: %+v auth %q", r, f.last(t).auth)
	}
	runCLI(t, f, map[string]string{"SSH_MCP_TOKEN": "env-tok"}, "", "hosts")
	if got := f.last(t).auth; got != "Bearer env-tok" {
		t.Errorf("env token: %q", got)
	}
}

func TestRunBudgetRawHostFlag(t *testing.T) {
	f := newFakeAPI(t, nil)
	r := runCLI(t, f, nil, "", "run", "-s", "s1", "--host", "h1", "--budget", "500", "--raw", "id")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	b := f.last(t).body
	if b["host"] != "h1" || b["session"] != "s1" || b["budget_tokens"] != float64(500) || b["raw"] != true {
		t.Errorf("body %v", b)
	}
}

func TestFSPatch(t *testing.T) {
	f := newFakeAPI(t, nil)
	r := runCLI(t, f, nil, "", "fs", "prod", "patch", "/etc/x", "--old", "a b", "--new", "c")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	want := `{"action":"patch","host":"prod","path":"/etc/x","old":"a b","new":"c"}`
	if got, _ := json.Marshal(f.last(t).body); !jsonEqual(t, string(got), want) {
		t.Errorf("body %s, want %s", got, want)
	}
}
