package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func (f *fakeEngine) Host(_ context.Context, c core.Caller, r core.HostRequest) (*core.Response, error) {
	f.note(c)
	f.mu.Lock()
	f.hosts = append(f.hosts, r)
	f.mu.Unlock()
	return &core.Response{Text: "added " + r.Alias}, nil
}

func toolNames(t *testing.T, opts Options) (names []string, size int, raw []byte) {
	t.Helper()
	cs := connect(t, startMCP(t, &fakeEngine{}, opts), nil)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
	}
	b, _ := json.Marshal(res)
	return names, len(b), b
}

func TestHostToolOnlyWithManageHosts(t *testing.T) {
	names, _, _ := toolNames(t, Options{})
	for _, n := range names {
		if n == "host" {
			t.Fatal("host tool must be absent by default")
		}
	}

	names, size, raw := toolNames(t, Options{ManageHosts: true})
	if !strings.Contains(strings.Join(names, ","), "host") {
		t.Fatalf("host tool missing: %v", names)
	}
	// 9000: the 8000B base plus the host tool (~0.9KB).
	// 10200: cp and forward added ~1.1KB.
	const budget = 10200
	t.Logf("tools/list with host: %d bytes (budget %d)", size, budget)
	if size > budget {
		t.Errorf("tools/list is %d bytes, budget %d", size, budget)
	}
	// Agents must not be offered a way to inline secrets.
	for _, banned := range []string{"password_value", "passphrase_value"} {
		if strings.Contains(string(raw), banned) {
			t.Errorf("schema exposes %s", banned)
		}
	}
}

func TestHostToolPassesRequest(t *testing.T) {
	eng := &fakeEngine{}
	cs := connect(t, startMCP(t, eng, Options{ManageHosts: true}), nil)
	res := call(t, cs, "host", map[string]any{
		"action": "add", "alias": "prod", "address": "root@1.2.3.4:2222", "password": "env:PW",
		"max_mode": "readonly", "trust": true, "temporary": true,
	})
	if res.IsError || textOf(t, res) != "added prod" {
		t.Fatalf("result %+v", res)
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.hosts) != 1 {
		t.Fatalf("engine calls: %d", len(eng.hosts))
	}
	r := eng.hosts[0]
	if r.Action != "add" || r.Alias != "prod" || r.Address != "root@1.2.3.4:2222" || r.Password != "env:PW" ||
		r.MaxMode != "readonly" || !r.Trust || !r.Temporary || r.PasswordValue != "" || r.PassphraseValue != "" {
		t.Errorf("request %+v", r)
	}
	if got := eng.callers[len(eng.callers)-1].Client; got != core.ClientMCP {
		t.Errorf("client = %q", got)
	}
}

// Inline secret values are not part of the MCP schema, so the SDK rejects them.
func TestHostToolRejectsSecretValues(t *testing.T) {
	eng := &fakeEngine{}
	cs := connect(t, startMCP(t, eng, Options{ManageHosts: true}), nil)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "host", Arguments: map[string]any{
		"action": "add", "alias": "x", "address": "h", "password_value": "hunter2",
	}})
	if err == nil && !res.IsError {
		t.Error("password_value was accepted")
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.hosts) != 0 {
		t.Errorf("engine was called: %+v", eng.hosts)
	}
}
