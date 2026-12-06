//go:build e2e

package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func connectMCP(t *testing.T) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "test"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: env.url + "/mcp"}, nil)
	if err != nil {
		t.Fatalf("connect %s/mcp: %v", env.url, err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func toolText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

func TestMCPEndpoint(t *testing.T) {
	cs := connectMCP(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	got := map[string]bool{}
	for _, tl := range tools.Tools {
		got[tl.Name] = true
	}
	for _, want := range []string{"run", "output", "job", "fs", "overview", "session", "policy"} {
		if !got[want] {
			t.Errorf("tool %q missing; have %v", want, got)
		}
	}

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "run",
		Arguments: map[string]any{"host": hostAlias, "cmds": []any{"echo via-mcp", "uname -s"}},
	})
	if err != nil {
		t.Fatalf("call run: %v", err)
	}
	if res.IsError {
		t.Fatalf("run returned an error result: %s", toolText(t, res))
	}
	mustContain(t, toolText(t, res), "via-mcp", "Linux")

	// A failing command is reported in the text, with the tag.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "run",
		Arguments: map[string]any{"host": hostAlias, "cmds": []any{map[string]any{"cmd": "exit 4", "id": "bad"}}},
	})
	if err != nil {
		t.Fatalf("call run: %v", err)
	}
	mustContain(t, toolText(t, res), "[bad] exit=4")

	// Bad input surfaces as an error result, not a protocol failure.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "run",
		Arguments: map[string]any{"host": "no-such-host", "cmds": []any{"true"}},
	})
	if err != nil {
		t.Fatalf("call run: %v", err)
	}
	if !res.IsError {
		t.Errorf("unknown host should be an error result: %s", toolText(t, res))
	}

	hosts, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "session", Arguments: map[string]any{"action": "hosts"}})
	if err != nil {
		t.Fatalf("call session: %v", err)
	}
	mustContain(t, toolText(t, hosts), hostAlias)
}

// MCP and CLI share one engine: a session opened over MCP is visible to the CLI.
func TestMCPSharesSessionsWithCLI(t *testing.T) {
	cs := connectMCP(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "session", Arguments: map[string]any{"action": "open", "host": hostAlias}})
	if err != nil || res.IsError {
		t.Fatalf("open: %v %v", err, res)
	}
	m := sessionRe.FindStringSubmatch(toolText(t, res))
	if m == nil {
		t.Fatalf("no session id in %q", toolText(t, res))
	}
	sid := m[1]
	t.Cleanup(func() { runCLI(nil, "session", "close", sid) })
	mustContain(t, cli(t, 0, "sessions").stdout, sid)
}
