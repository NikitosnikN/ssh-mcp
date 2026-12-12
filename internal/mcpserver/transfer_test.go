package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func (f *fakeEngine) Copy(_ context.Context, c core.Caller, r core.CopyRequest) (*core.Response, error) {
	f.note(c)
	f.mu.Lock()
	f.copies = append(f.copies, r)
	f.mu.Unlock()
	return &core.Response{Text: r.Action + "ed"}, nil
}

func (f *fakeEngine) Forward(_ context.Context, c core.Caller, r core.ForwardRequest) (*core.Response, error) {
	f.note(c)
	f.mu.Lock()
	f.fwds = append(f.fwds, r)
	f.mu.Unlock()
	if r.Action == "close" && r.ID == "" {
		return nil, core.Errf(core.ErrBadRequest, "id required")
	}
	return &core.Response{Text: "f1 prod L 127.0.0.1:5432 → localhost:5432 up 0s"}, nil
}

func TestCopyAndForwardTools(t *testing.T) {
	eng := &fakeEngine{}
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	res := call(t, cs, "cp", map[string]any{"action": "upload", "host": "prod", "local": "/tmp/a", "remote": "/srv/", "recursive": true})
	if res.IsError || textOf(t, res) != "uploaded" {
		t.Fatalf("cp: %s", textOf(t, res))
	}
	if got := eng.copies[0]; got != (core.CopyRequest{Action: "upload", Host: "prod", Local: "/tmp/a", Remote: "/srv/", Recursive: true}) {
		t.Fatalf("cp request = %+v", got)
	}
	res = call(t, cs, "forward", map[string]any{"action": "open", "host": "prod", "remote": "5432", "local": "15432", "reverse": false, "name": "pg"})
	if res.IsError || !strings.Contains(textOf(t, res), "up") {
		t.Fatalf("forward: %s", textOf(t, res))
	}
	if got := eng.fwds[0]; got != (core.ForwardRequest{Action: "open", Host: "prod", Remote: "5432", Local: "15432", Name: "pg"}) {
		t.Fatalf("forward request = %+v", got)
	}
	if res := call(t, cs, "forward", map[string]any{"action": "close"}); !res.IsError {
		t.Fatal("engine error must be a tool error")
	}
	if eng.callers[0].Client != ClientName {
		t.Fatalf("caller = %+v", eng.callers[0])
	}
}

func TestCopyAndForwardSchemas(t *testing.T) {
	cs := connect(t, startMCP(t, &fakeEngine{}, Options{}), nil)
	// Unknown properties and bad enum values are rejected before the engine.
	for name, args := range map[string]map[string]any{
		"cp":      {"action": "upload", "local": "/a", "remote": "/b", "password": "x"},
		"forward": {"action": "tunnel"},
	} {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err == nil && !res.IsError {
			t.Errorf("%s accepted %v", name, args)
		}
	}
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range res.Tools {
		if tl.Name != "cp" && tl.Name != "forward" {
			continue
		}
		b, _ := json.Marshal(tl.InputSchema)
		t.Logf("%s schema: %d bytes", tl.Name, len(b))
		if len(b) > 900 {
			t.Errorf("%s schema is %d bytes", tl.Name, len(b))
		}
	}
}
