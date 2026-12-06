package client

import (
	"reflect"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// waitBody returns the "for" array of the single recorded wait request.
func waitBody(t *testing.T, f *fakeAPI) recorded {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) != 1 || f.reqs[0].endpoint != "wait" {
		t.Fatalf("requests: %+v", f.reqs)
	}
	return f.reqs[0]
}

func TestWaitMapsFlagsToConditions(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []any
	}{
		{"port", []string{"wait", "prod", "--port", "8080"},
			[]any{map[string]any{"port": float64(8080)}}},
		{"http with status and contains",
			[]string{"wait", "prod", "--http", "http://x/h", "--status", "204", "--contains", "ok"},
			[]any{map[string]any{"http": "http://x/h", "status": float64(204), "contains": "ok"}}},
		{"modifiers bind to the preceding condition",
			[]string{"wait", "prod", "--http", "http://a", "--status", "200", "--http", "http://b", "--cmd", "true", "--contains", "x"},
			[]any{
				map[string]any{"http": "http://a", "status": float64(200)},
				map[string]any{"http": "http://b"},
				map[string]any{"cmd": "true", "contains": "x"},
			}},
		{"absent file and service state",
			[]string{"wait", "prod", "--file", "/tmp/l", "--absent", "--service", "nginx", "--state", "inactive"},
			[]any{
				map[string]any{"file": "/tmp/l", "absent": true},
				map[string]any{"service": "nginx", "state": "inactive"},
			}},
		{"log with pattern, equals form",
			[]string{"wait", "prod", "--log=/var/log/a.log", "--pattern=ready|up"},
			[]any{map[string]any{"log": "/var/log/a.log", "pattern": "ready|up"}}},
		{"unit job process tcp",
			[]string{"wait", "prod", "--unit", "app", "--pattern", "started", "--job", "j3", "--process", "nginx", "--absent", "--tcp", "db:5432"},
			[]any{
				map[string]any{"unit": "app", "pattern": "started"},
				map[string]any{"job": "j3"},
				map[string]any{"process": "nginx", "absent": true},
				map[string]any{"tcp": "db:5432"},
			}},
		{"for json then flags",
			[]string{"wait", "prod", "--for", `[{"port":80}]`, "--file", "/x"},
			[]any{map[string]any{"port": float64(80)}, map[string]any{"file": "/x"}}},
		{"flags before positional host",
			[]string{"wait", "--port", "22", "prod"},
			[]any{map[string]any{"port": float64(22)}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAPI(t, nil)
			r := runCLI(t, f, nil, "", tt.args...)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			got := waitBody(t, f).body["for"]
			if !reflect.DeepEqual(got, any(tt.want)) {
				t.Errorf("for = %#v\nwant  %#v", got, tt.want)
			}
		})
	}
}

func TestWaitRequestFields(t *testing.T) {
	f := newFakeAPI(t, nil)
	r := runCLI(t, f, nil, "", "wait", "-s", "s2", "--host", "h1", "--port", "80", "--any",
		"--timeout", "2m", "--interval", "500ms")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	b := waitBody(t, f).body
	if b["session"] != "s2" || b["host"] != "h1" || b["any"] != true || b["timeout"] != "2m" || b["interval"] != "500ms" {
		t.Errorf("body: %v", b)
	}
}

func TestWaitUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		msg  string
	}{
		{"no conditions", []string{"wait", "prod"}, "at least one condition"},
		{"no host", []string{"wait", "--port", "80"}, "host or -s"},
		{"modifier first", []string{"wait", "prod", "--status", "200"}, "must follow"},
		{"bad port", []string{"wait", "prod", "--port", "x"}, "invalid --port"},
		{"bad status", []string{"wait", "prod", "--http", "http://a", "--status", "x"}, "invalid --status"},
		{"bad for", []string{"wait", "prod", "--for", "{"}, "invalid --for"},
		{"unknown for field", []string{"wait", "prod", "--for", `[{"nope":1}]`}, "invalid --for"},
		{"extra arg", []string{"wait", "prod", "extra", "--port", "1"}, "unexpected argument"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAPI(t, nil)
			r := runCLI(t, f, nil, "", tt.args...)
			if r.code != ExitUsage || !strings.Contains(r.err, tt.msg) {
				t.Errorf("exit %d stderr %q, want %d containing %q", r.code, r.err, ExitUsage, tt.msg)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.reqs) != 0 {
				t.Errorf("request sent despite usage error: %v", f.reqs)
			}
		})
	}
}

func TestWaitExitCodes(t *testing.T) {
	reply := func(resp core.Response) func(string, map[string]any, int) (int, any) {
		return func(string, map[string]any, int) (int, any) { return 200, resp }
	}
	f := newFakeAPI(t, reply(core.Response{Text: "wait ok 1.0s (all)\n✓ port 80"}))
	r := runCLI(t, f, nil, "", "wait", "prod", "--port", "80")
	if r.code != 0 || !strings.Contains(r.out, "wait ok") {
		t.Errorf("ok: exit %d out %q", r.code, r.out)
	}

	f = newFakeAPI(t, reply(core.Response{Text: "wait timeout 1s (all): 0/1 met\n✗ port 80: closed", Failed: true}))
	r = runCLI(t, f, nil, "", "wait", "prod", "--port", "80")
	if r.code != ExitFail || !strings.Contains(r.out, "✗ port 80") {
		t.Errorf("timeout: exit %d out %q", r.code, r.out)
	}

	f = newFakeAPI(t, func(string, map[string]any, int) (int, any) {
		return 400, map[string]any{"error": map[string]any{"code": "bad_request", "message": "for[1]: nope"}}
	})
	r = runCLI(t, f, nil, "", "wait", "prod", "--port", "80")
	if r.code != ExitFail || !strings.Contains(r.err, "for[1]: nope") {
		t.Errorf("api error: exit %d err %q", r.code, r.err)
	}
}

func TestWaitJSONOutput(t *testing.T) {
	f := newFakeAPI(t, func(string, map[string]any, int) (int, any) {
		return 200, core.Response{Text: "wait ok", Data: core.WaitResult{Status: "ok", Mode: "all"}}
	})
	r := runCLI(t, f, nil, "", "--json", "wait", "prod", "--port", "80")
	if r.code != 0 || !strings.Contains(r.out, `"status":"ok"`) {
		t.Errorf("exit %d out %q", r.code, r.out)
	}
}
