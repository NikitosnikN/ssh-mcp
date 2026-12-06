package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func (f *fakeEngine) Logs(_ context.Context, c core.Caller, r core.LogsRequest) (*core.Response, error) {
	f.note(c)
	f.mu.Lock()
	f.logs = append(f.logs, r)
	f.mu.Unlock()
	if f.logsFn != nil {
		return f.logsFn(r)
	}
	return &core.Response{Text: "logs ok"}, nil
}

func TestLogsToolPassesRequest(t *testing.T) {
	eng := &fakeEngine{logsFn: func(r core.LogsRequest) (*core.Response, error) {
		return &core.Response{Text: "prod s1 logs unit nginx\n3 lines → 1 template", Data: map[string]any{"n": 1}}, nil
	}}
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	res := call(t, cs, "logs", map[string]any{
		"host": "prod", "unit": "nginx", "since": "1h", "lines": 500, "level": "warn", "grep": "refused",
		"since_last": true, "raw": true, "group": false, "max_templates": 5, "budget_tokens": 300, "sort": "count",
	})
	if res.IsError {
		t.Fatalf("tool error: %s", textOf(t, res))
	}
	if got := textOf(t, res); !strings.Contains(got, "3 lines → 1 template") {
		t.Errorf("text %q", got)
	}
	if len(eng.logs) != 1 {
		t.Fatalf("engine got %d logs calls", len(eng.logs))
	}
	got := eng.logs[0]
	off := false
	want := core.LogsRequest{
		Host: "prod", Unit: "nginx", Since: "1h", Lines: 500, Level: "warn", Grep: "refused",
		SinceLast: true, Raw: true, Group: &off, MaxTemplates: 5, BudgetTokens: 300, Sort: "count",
	}
	if got.Group == nil || *got.Group || got.Host != want.Host || got.Unit != want.Unit || got.Since != want.Since ||
		got.Lines != want.Lines || got.Level != want.Level || got.Grep != want.Grep || !got.SinceLast || !got.Raw ||
		got.MaxTemplates != 5 || got.BudgetTokens != 300 || got.Sort != "count" {
		t.Errorf("request = %+v, want %+v", got, want)
	}
	if eng.callers[0].Namespace != "agent1" || eng.callers[0].Client != ClientName {
		t.Errorf("caller %+v", eng.callers[0])
	}
}

func TestLogsToolErrorsAndSchema(t *testing.T) {
	eng := &fakeEngine{logsFn: func(core.LogsRequest) (*core.Response, error) {
		return nil, core.Errf(core.ErrBadRequest, "set exactly one source")
	}}
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	res := call(t, cs, "logs", map[string]any{"host": "prod"})
	if !res.IsError || !strings.Contains(textOf(t, res), "exactly one source") {
		t.Errorf("engine error must reach the model: %+v", res)
	}

	// Unknown properties are rejected by the schema, not silently dropped.
	if r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "logs", Arguments: map[string]any{"unit": "x", "bogus": 1}}); err == nil && !r.IsError {
		t.Error("unknown property accepted")
	}

	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		if tl.Name != "logs" {
			continue
		}
		b, _ := json.Marshal(tl)
		t.Logf("logs tool definition: %d bytes", len(b))
		if len(b) > 1100 {
			t.Errorf("logs tool definition is %d bytes, want <= 1100", len(b))
		}
		if strings.Count(tl.Description, "\n") > 0 || len(tl.Description) > 140 {
			t.Errorf("description too long: %q", tl.Description)
		}
		return
	}
	t.Fatal("logs tool not listed")
}
