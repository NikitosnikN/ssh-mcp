package mcpserver

import (
	"context"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// logsDescription is the tools/list text of the logs tool; keep it short.
const logsDescription = "Logs of a unit, file, container or journal: similar lines clustered into templates with counts. since_last = only new lines."

func addLogsTool(h *handlers, s *mcp.Server, eng core.Engine) {
	addTool(h, s, "logs", logsDescription, logsSchema(),
		func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in core.LogsRequest) (*core.Response, error) {
			return eng.Logs(ctx, c, in)
		})
}

// logsSchema is written by hand: it stays much smaller than the reflected
// one, and group is a plain boolean instead of a nullable one.
func logsSchema() *jsonschema.Schema {
	str := func(desc string) *jsonschema.Schema { return &jsonschema.Schema{Type: "string", Description: desc} }
	boolean := func(desc string) *jsonschema.Schema { return &jsonschema.Schema{Type: "boolean", Description: desc} }
	integer := func(desc string) *jsonschema.Schema { return &jsonschema.Schema{Type: "integer", Description: desc} }
	return &jsonschema.Schema{
		Type: "object",
		Properties: map[string]*jsonschema.Schema{
			"host":          str(""),
			"session":       str(""),
			"unit":          str("systemd unit"),
			"file":          str("path"),
			"docker":        str("container"),
			"journal":       boolean("whole journal"),
			"since":         str("10m|2h|1d|RFC3339|boot"),
			"lines":         integer("scan N (2000, max 20000)"),
			"level":         str("min: debug|info|warn|error|crit"),
			"grep":          str("ERE, applied on host"),
			"raw":           boolean("no clustering"),
			"since_last":    boolean("only new since last call"),
			"group":         boolean("default true"),
			"max_templates": integer(""),
			"budget_tokens": integer(""),
			"sort":          str("severity|count|time"),
		},
		AdditionalProperties: &jsonschema.Schema{Not: &jsonschema.Schema{}},
	}
}
