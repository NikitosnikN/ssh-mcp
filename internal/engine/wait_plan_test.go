package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func TestPlanWaitValidation(t *testing.T) {
	file := core.WaitCond{File: "/x"}
	tests := []struct {
		name string
		req  core.WaitRequest
		msg  string // "" = valid
	}{
		{"valid", core.WaitRequest{For: []core.WaitCond{file}}, ""},
		{"no conditions", core.WaitRequest{}, "no conditions"},
		{"empty condition", core.WaitRequest{For: []core.WaitCond{{}}}, "for[1]: no condition kind"},
		{"two kinds", core.WaitRequest{For: []core.WaitCond{file, {Port: 80, File: "/y"}}}, "for[2]: exactly one condition kind allowed, got port+file"},
		{"bad port", core.WaitRequest{For: []core.WaitCond{{Port: 70000}}}, "invalid port"},
		{"bad tcp", core.WaitRequest{For: []core.WaitCond{{TCP: "nohostport"}}}, "want host:port"},
		{"bad url", core.WaitRequest{For: []core.WaitCond{{HTTP: "ftp://x"}}}, "invalid http url"},
		{"bad status", core.WaitRequest{For: []core.WaitCond{{HTTP: "http://x", Status: 7}}}, "invalid status"},
		{"log needs pattern", core.WaitRequest{For: []core.WaitCond{{Log: "/l"}}}, "needs a pattern"},
		{"unit needs pattern", core.WaitRequest{For: []core.WaitCond{{Unit: "app"}}}, "needs a pattern"},
		{"flag-like service", core.WaitRequest{For: []core.WaitCond{{Service: "--all"}}}, "invalid service"},
		{"blank cmd", core.WaitRequest{For: []core.WaitCond{{Cmd: "  "}}}, "empty cmd"},
		{"status on port", core.WaitRequest{For: []core.WaitCond{{Port: 80, Status: 200}}}, `"status" does not apply to port`},
		{"pattern on file", core.WaitRequest{For: []core.WaitCond{{File: "/x", Pattern: "a"}}}, `"pattern" does not apply`},
		{"absent on http", core.WaitRequest{For: []core.WaitCond{{HTTP: "http://x", Absent: true}}}, `"absent" does not apply`},
		{"state on file", core.WaitRequest{For: []core.WaitCond{{File: "/x", State: "up"}}}, `"state" does not apply`},
		{"contains on cmd ok", core.WaitRequest{For: []core.WaitCond{{Cmd: "true", Contains: "a"}}}, ""},
		{"bad timeout", core.WaitRequest{For: []core.WaitCond{file}, Timeout: "soon"}, "invalid timeout"},
		{"zero timeout", core.WaitRequest{For: []core.WaitCond{file}, Timeout: "0s"}, "must be positive"},
		{"timeout too long", core.WaitRequest{For: []core.WaitCond{file}, Timeout: "16m"}, "exceeds the maximum"},
		{"bad interval", core.WaitRequest{For: []core.WaitCond{file}, Interval: "x"}, "invalid interval"},
		{"too many", core.WaitRequest{For: make([]core.WaitCond, 33)}, "too many conditions"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := planWait(tt.req)
			if tt.msg == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.msg) {
				t.Fatalf("error %v, want containing %q", err, tt.msg)
			}
			wantErrCode(t, err, core.ErrBadRequest)
		})
	}
}

func TestPlanWaitDefaultsAndBounds(t *testing.T) {
	file := []core.WaitCond{{File: "/x"}}
	p := mustPlan(t, core.WaitRequest{For: file})
	if p.timeout != 60*time.Second || p.interval != time.Second || p.any {
		t.Errorf("defaults: %+v", p)
	}
	p = mustPlan(t, core.WaitRequest{For: file, Timeout: "15m", Interval: "10ms", Any: true})
	if p.timeout != 15*time.Minute || p.interval != 200*time.Millisecond || !p.any {
		t.Errorf("bounds: %+v", p)
	}
	p = mustPlan(t, core.WaitRequest{For: file, Timeout: "30", Interval: "2"}) // bare seconds
	if p.timeout != 30*time.Second || p.interval != 2*time.Second {
		t.Errorf("bare seconds: %+v", p)
	}
}

func TestWaitCondKinds(t *testing.T) {
	c := core.WaitCond{Port: 1, Process: "p", Absent: true}
	if got := strings.Join(c.Kinds(), ","); got != "port,process" {
		t.Errorf("kinds %q", got)
	}
}

func TestRenderWait(t *testing.T) {
	p := mustPlan(t, core.WaitRequest{For: []core.WaitCond{
		{Port: 8080},
		{HTTP: "http://127.0.0.1:8080/health", Status: 200},
		{Service: "nginx"},
		{File: "/x", Absent: true},
		{Log: "/l", Pattern: "up"},
	}})
	r := &core.WaitResult{
		Status: core.WaitTimeout, Mode: "all", ElapsedMS: 60000, TimeoutMS: 60000, Met: 2, Total: 5,
		Conditions: []core.WaitCondResult{
			{Kind: "port", Target: "8080", Met: true, Value: "listening"},
			{Kind: "http", Target: "http://127.0.0.1:8080/health", Value: "503"},
			{Kind: "service", Target: "nginx", Value: "activating"},
			{Kind: "file", Target: "/x", Met: true, Absent: true, Value: "missing"},
			{Kind: "log", Target: "/l", Value: "no match"},
		},
	}
	want := "wait timeout 60s (all): 2/5 met\n" +
		"✓ port 8080\n" +
		"✗ http://127.0.0.1:8080/health: 503 (want 200)\n" +
		"✗ service nginx: activating\n" +
		"✓ file /x absent\n" +
		"✗ log /l: no match"
	if got := renderWait(p, r); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}

	r.Status, r.ElapsedMS, r.Met = core.WaitOK, 12400, 5
	for i := range r.Conditions {
		r.Conditions[i].Met = true
	}
	r.Conditions[1].Value = "200"
	r.Conditions[4].Value = "app is up"
	got := renderWait(p, r)
	for _, w := range []string{"wait ok 12.4s (all)\n", "✓ http://127.0.0.1:8080/health 200\n", "✓ log /l: app is up"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
}
