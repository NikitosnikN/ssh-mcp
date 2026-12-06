package mcpserver

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func TestWaitToolSchemaIsCompact(t *testing.T) {
	cs := connect(t, startMCP(t, &fakeEngine{}, Options{}), nil)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range res.Tools {
		if tl.Name != "wait" {
			continue
		}
		b, _ := json.Marshal(tl)
		t.Logf("wait tool: %d bytes", len(b))
		var schema struct {
			Properties map[string]struct {
				Items struct {
					Properties map[string]json.RawMessage `json:"properties"`
				} `json:"items"`
			} `json:"properties"`
			Required []string `json:"required"`
		}
		raw, _ := json.Marshal(tl.InputSchema)
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"for", "any", "timeout", "interval", "host", "session"} {
			if _, ok := schema.Properties[f]; !ok {
				t.Errorf("schema lacks %q", f)
			}
		}
		for _, f := range []string{"port", "tcp", "http", "service", "file", "log", "unit", "cmd", "job", "process",
			"status", "contains", "state", "pattern", "absent"} {
			if _, ok := schema.Properties["for"].Items.Properties[f]; !ok {
				t.Errorf("for[] item schema lacks %q", f)
			}
		}
		if !reflect.DeepEqual(schema.Required, []string{"for"}) {
			t.Errorf("required = %v, want [for]", schema.Required)
		}
		return
	}
	t.Fatal("wait tool not listed")
}

func TestWaitToolRoutesToEngine(t *testing.T) {
	eng := &fakeEngine{waitFn: func(r core.WaitRequest) (*core.Response, error) {
		return &core.Response{Text: "wait timeout 5s (all): 0/1 met\n✗ port 80: closed", Failed: true, Data: map[string]any{"status": "timeout"}}, nil
	}}
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	res := call(t, cs, "wait", map[string]any{
		"host": "prod", "timeout": "5s", "any": true,
		"for": []any{
			map[string]any{"port": 80},
			map[string]any{"http": "http://x/h", "status": 204, "contains": "ok"},
			map[string]any{"file": "/x", "absent": true},
		},
	})
	if got := textOf(t, res); got != "wait timeout 5s (all): 0/1 met\n✗ port 80: closed" {
		t.Errorf("text %q", got)
	}
	if len(eng.waits) != 1 {
		t.Fatalf("%d wait calls", len(eng.waits))
	}
	want := core.WaitRequest{
		Host: "prod", Timeout: "5s", Any: true,
		For: []core.WaitCond{
			{Port: 80},
			{HTTP: "http://x/h", Status: 204, Contains: "ok"},
			{File: "/x", Absent: true},
		},
	}
	if !reflect.DeepEqual(eng.waits[0], want) {
		t.Errorf("request %+v\nwant    %+v", eng.waits[0], want)
	}
	if c := eng.callers[0]; c.Client != ClientName || c.Namespace != "agent1" {
		t.Errorf("caller %+v", c)
	}
}

func TestWaitToolErrorsBecomeIsError(t *testing.T) {
	eng := &fakeEngine{waitFn: func(core.WaitRequest) (*core.Response, error) {
		return nil, core.Errf(core.ErrBadRequest, "for[1]: no condition kind set")
	}}
	cs := connect(t, startMCP(t, eng, Options{}), nil)
	res := call(t, cs, "wait", map[string]any{"for": []any{map[string]any{}}})
	if !res.IsError || textOf(t, res) != "for[1]: no condition kind set" {
		t.Errorf("IsError=%v text=%q", res.IsError, textOf(t, res))
	}
}
