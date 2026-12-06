package client

import (
	"reflect"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func TestLogsMapsFlagsToRequest(t *testing.T) {
	tests := []struct {
		name string
		args []string
		env  map[string]string
		want map[string]any
	}{
		{"unit with filters",
			[]string{"logs", "prod", "--unit", "nginx", "--since", "1h", "--level", "warn", "--grep", "refused|reset", "-n", "500", "--new"},
			nil,
			map[string]any{"host": "prod", "unit": "nginx", "since": "1h", "level": "warn", "grep": "refused|reset", "lines": float64(500), "since_last": true}},
		{"file, flags before host", []string{"logs", "--file", "/var/log/auth.log", "prod", "--raw"}, nil,
			map[string]any{"host": "prod", "file": "/var/log/auth.log", "raw": true}},
		{"docker with session", []string{"logs", "-s", "s2", "--docker", "api", "--since", "10m"}, nil,
			map[string]any{"session": "s2", "docker": "api", "since": "10m"}},
		{"journal, host flag", []string{"logs", "--host", "prod", "--journal", "--level", "err", "--sort", "count", "--max-templates", "5", "--budget", "300"}, nil,
			map[string]any{"host": "prod", "journal": true, "level": "err", "sort": "count", "max_templates": float64(5), "budget_tokens": float64(300)}},
		{"no-group", []string{"logs", "prod", "--unit", "x", "--no-group"}, nil,
			map[string]any{"host": "prod", "unit": "x", "group": false}},
		{"session from env", []string{"logs", "--unit", "x"}, map[string]string{"SSH_MCP_SESSION": "s3"},
			map[string]any{"session": "s3", "unit": "x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAPI(t, nil)
			r := runCLI(t, f, tt.env, "", tt.args...)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.err)
			}
			rec := f.last(t)
			if rec.endpoint != "logs" || !reflect.DeepEqual(rec.body, tt.want) {
				t.Errorf("endpoint %q body %v, want %v", rec.endpoint, rec.body, tt.want)
			}
			if r.out != "logs done\n" {
				t.Errorf("stdout %q", r.out)
			}
		})
	}
}

func TestLogsUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no source", []string{"logs", "prod"}, "exactly one of"},
		{"two sources", []string{"logs", "prod", "--unit", "a", "--file", "/b"}, "exactly one of"},
		{"no host", []string{"logs", "--unit", "a"}, "host or -s"},
		{"extra arg", []string{"logs", "prod", "extra", "--unit", "a"}, "unexpected argument"},
		{"unknown flag", []string{"logs", "prod", "--unit", "a", "--nope"}, "nope"},
	}
	for _, tt := range tests {
		f := newFakeAPI(t, nil)
		r := runCLI(t, f, nil, "", tt.args...)
		if r.code != ExitUsage || !strings.Contains(r.err, tt.want) {
			t.Errorf("%s: exit %d stderr %q", tt.name, r.code, r.err)
		}
		f.mu.Lock()
		n := len(f.reqs)
		f.mu.Unlock()
		if n != 0 {
			t.Errorf("%s: usage error still reached the server", tt.name)
		}
	}
}

func TestLogsExitCodes(t *testing.T) {
	ok := func(string, map[string]any, int) (int, any) {
		return 200, core.Response{Text: "prod s1 logs unit x\nno new lines"}
	}
	r := runCLI(t, newFakeAPI(t, ok), nil, "", "logs", "prod", "--unit", "x", "--new")
	if r.code != 0 || !strings.Contains(r.out, "no new lines") {
		t.Errorf("empty result must exit 0: %d %q", r.code, r.out)
	}

	denied := func(string, map[string]any, int) (int, any) {
		return 200, core.Response{Text: "logs denied: policy", IsError: true, Failed: true}
	}
	r = runCLI(t, newFakeAPI(t, denied), nil, "", "logs", "prod", "--unit", "x")
	if r.code != ExitFail || !strings.Contains(r.out, "logs denied") {
		t.Errorf("denied: exit %d out %q", r.code, r.out)
	}

	apiErr := func(string, map[string]any, int) (int, any) {
		return 400, map[string]any{"error": map[string]any{"code": "bad_request", "message": "invalid level \"x\""}}
	}
	r = runCLI(t, newFakeAPI(t, apiErr), nil, "", "logs", "prod", "--unit", "x", "--level", "x")
	if r.code != ExitFail || !strings.Contains(r.err, "invalid level") {
		t.Errorf("api error: exit %d stderr %q", r.code, r.err)
	}

	r = runCLI(t, newFakeAPI(t, ok), nil, "", "--json", "logs", "prod", "--unit", "x")
	if r.code != 0 || !strings.HasPrefix(r.out, `{"text":`) {
		t.Errorf("--json: %d %q", r.code, r.out)
	}
}
