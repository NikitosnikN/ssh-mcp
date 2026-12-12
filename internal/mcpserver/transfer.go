package mcpserver

import (
	"context"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Tool descriptions; keep them short (tools/list is size-budgeted).
const (
	cpDescription      = "Copy files/dirs between this machine and a host over SFTP: upload or download (atomic, scp-style)."
	forwardDescription = "SSH port forwards (-L, or -R with reverse) that auto-reconnect: open, list (status, traffic), close."
)

func addTransferTools(h *handlers, s *mcp.Server, eng core.Engine) {
	addTool(h, s, "cp", cpDescription, cpSchema(),
		func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in core.CopyRequest) (*core.Response, error) {
			return eng.Copy(ctx, c, in)
		})
	addTool(h, s, "forward", forwardDescription, forwardSchema(),
		func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in core.ForwardRequest) (*core.Response, error) {
			return eng.Forward(ctx, c, in)
		})
}

func str(desc string) *jsonschema.Schema {
	return &jsonschema.Schema{Type: "string", Description: desc}
}
func boolean(desc string) *jsonschema.Schema {
	return &jsonschema.Schema{Type: "boolean", Description: desc}
}

// strict builds an object schema without additional properties.
func strict(props map[string]*jsonschema.Schema, required ...string) *jsonschema.Schema {
	return &jsonschema.Schema{Type: "object", Properties: props, Required: required,
		AdditionalProperties: &jsonschema.Schema{Not: &jsonschema.Schema{}}}
}

func cpSchema() *jsonschema.Schema {
	return strict(map[string]*jsonschema.Schema{
		"action":    {Type: "string", Enum: []any{core.CopyUpload, core.CopyDownload}},
		"host":      str(""),
		"session":   str(""),
		"local":     str("absolute path here"),
		"remote":    str("path on host"),
		"recursive": boolean("directories"),
	}, "action", "local", "remote")
}

func forwardSchema() *jsonschema.Schema {
	return strict(map[string]*jsonschema.Schema{
		"action":  {Type: "string", Enum: []any{core.ForwardOpen, core.ForwardList, core.ForwardClose}},
		"host":    str(""),
		"session": str(""),
		"name":    str("config preset"),
		"remote":  str("host side: target, or listen addr if reverse (port or host:port)"),
		"local":   str("this side: listen addr (default: remote port), or target if reverse"),
		"reverse": boolean(""),
		"id":      str("for close, or all"),
	}, "action")
}
