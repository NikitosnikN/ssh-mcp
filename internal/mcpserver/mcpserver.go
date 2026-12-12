// Package mcpserver exposes a core.Engine as an MCP server (tools + resources).
//
// It is a thin adapter: every tool takes the matching core request struct as
// input and returns the engine's compact Response.Text as a single text block.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Options configures the MCP server.
type Options struct {
	// Structured also fills structuredContent with Response.Data. Off by
	// default: it duplicates the text result and costs tokens.
	Structured bool
	// Version is reported in the MCP initialize result (default "dev").
	Version string
	// ManageHosts registers the host tool (add/remove hosts).
	ManageHosts bool
}

// ClientName is the core.Caller.Client value for MCP requests.
const ClientName = core.ClientMCP

// callerExtraKey is the TokenInfo.Extra key under which the HTTP layer stores
// the authenticated core.Caller.
const callerExtraKey = "ssh-mcp.caller"

// NewTokenInfo wraps an authenticated caller for auth.RequireBearerToken
// verifiers, so tool and resource handlers can recover it from the request.
// userID must be unique per credential: the SDK uses it to stop one token
// from resuming another token's MCP session.
func NewTokenInfo(userID string, c core.Caller) *auth.TokenInfo {
	return &auth.TokenInfo{UserID: userID, Extra: map[string]any{callerExtraKey: c}}
}

func callerFrom(extra *mcp.RequestExtra) core.Caller {
	c := core.Caller{}
	if extra != nil && extra.TokenInfo != nil {
		if v, ok := extra.TokenInfo.Extra[callerExtraKey].(core.Caller); ok {
			c = v
		}
	}
	c.Client = ClientName
	return c
}

// Resource URIs.
const (
	uriHosts    = "sshmcp://hosts"
	uriSessions = "sshmcp://sessions"
	uriOutput   = "sshmcp://output/"
)

// maxConfirmRounds bounds elicitation retries for one tool call.
const maxConfirmRounds = 3

// New builds an MCP server with the ssh-mcp tools and 3 resources.
func New(eng core.Engine, opts Options) *mcp.Server {
	v := opts.Version
	if v == "" {
		v = "dev"
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "ssh-mcp", Version: v}, nil)
	h := &handlers{eng: eng, opts: opts}

	addTool(h, srv, "run",
		"Run shell commands on a host (persistent SSH session). cmds[] is one batch; output is shaped, full text kept as out:id.",
		runSchema(), func(ctx context.Context, r *mcp.CallToolRequest, c core.Caller, in core.RunRequest) (*core.Response, error) {
			return h.run(ctx, r, c, in)
		})
	addTool(h, srv, "output",
		"Slice a stored output by id: grep, line range, jq. Never re-runs the command.",
		schemaFor[core.OutputRequest](nil), func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in core.OutputRequest) (*core.Response, error) {
			return eng.Output(ctx, c, in)
		})
	addTool(h, srv, "job",
		"Background jobs: read (only new output), wait, kill, list.",
		schemaFor[core.JobRequest](nil), func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in core.JobRequest) (*core.Response, error) {
			return eng.Job(ctx, c, in)
		})
	addTool(h, srv, "fs",
		"Remote files over SFTP: read (line range), ls, stat, write, patch. No heredocs needed.",
		schemaFor[core.FSRequest](nil), func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in core.FSRequest) (*core.Response, error) {
			return eng.FS(ctx, c, in)
		})
	addTool(h, srv, "overview",
		"Compact host health snapshot (load, mem, disk, services, ports, docker) in one call.",
		schemaFor[core.OverviewRequest](nil), func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in core.OverviewRequest) (*core.Response, error) {
			return eng.Overview(ctx, c, in)
		})
	addTool(h, srv, "session",
		"Sessions: open (mode), list, close, set cwd/env/mode, hosts (known aliases).",
		schemaFor[core.SessionRequest](nil), func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in core.SessionRequest) (*core.Response, error) {
			return eng.Session(ctx, c, in)
		})
	addTool(h, srv, "policy",
		"Check if a command is allowed (check) or list allowlist categories (show). Runs nothing.",
		schemaFor[core.PolicyRequest](nil), func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in core.PolicyRequest) (*core.Response, error) {
			return eng.Policy(ctx, c, in)
		})
	addTool(h, srv, "wait",
		"Block until conditions hold: port, tcp, http, service, file, new log line, cmd, job, process. Replaces sleep+check loops.",
		schemaFor[core.WaitRequest](nil), func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in core.WaitRequest) (*core.Response, error) {
			return eng.Wait(ctx, c, in)
		})
	addLogsTool(h, srv, eng)
	addTransferTools(h, srv, eng)
	if opts.ManageHosts {
		addHostTool(h, srv, eng)
	}

	srv.AddResource(&mcp.Resource{URI: uriHosts, Name: "hosts", MIMEType: "text/plain",
		Description: "Known host aliases"}, h.readFixed(func(ctx context.Context, c core.Caller) (*core.Response, error) {
		return eng.Session(ctx, c, core.SessionRequest{Action: "hosts"})
	}))
	srv.AddResource(&mcp.Resource{URI: uriSessions, Name: "sessions", MIMEType: "text/plain",
		Description: "Open sessions"}, h.readFixed(func(ctx context.Context, c core.Caller) (*core.Response, error) {
		return eng.Session(ctx, c, core.SessionRequest{Action: "list"})
	}))
	srv.AddResourceTemplate(&mcp.ResourceTemplate{URITemplate: uriOutput + "{id}", Name: "output", MIMEType: "text/plain",
		Description: "Stored command output"}, h.readOutput)
	return srv
}

type handlers struct {
	eng  core.Engine
	opts Options
}

// addTool registers one tool. The input schema is passed explicitly because
// the one inferred from core types would reject string items in run.cmds.
func addTool[In any](h *handlers, s *mcp.Server, name, desc string, schema *jsonschema.Schema,
	call func(context.Context, *mcp.CallToolRequest, core.Caller, In) (*core.Response, error)) {
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: desc, InputSchema: schema},
		func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
			resp, err := call(ctx, req, callerFrom(req.GetExtra()), in)
			return h.result(resp, err), nil, nil
		})
}

// result converts an engine outcome into a tool result. Engine errors become
// IsError results so the model can see and correct them.
func (h *handlers) result(resp *core.Response, err error) *mcp.CallToolResult {
	if err != nil {
		return textResult(err.Error(), true)
	}
	if resp == nil {
		return textResult("", false)
	}
	res := textResult(resp.Text, resp.IsError)
	if h.opts.Structured && resp.Data != nil {
		res.StructuredContent = resp.Data
	}
	return res
}

func textResult(text string, isErr bool) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: isErr}
}

// run executes a batch and resolves confirmation requests: by eliciting the
// user when the client supports it, otherwise by surfacing the confirm token
// to the agent.
func (h *handlers) run(ctx context.Context, req *mcp.CallToolRequest, c core.Caller, in core.RunRequest) (*core.Response, error) {
	resp, err := h.eng.Run(ctx, c, in)
	for round := 0; err == nil && resp != nil && resp.Confirm != nil; round++ {
		cf := resp.Confirm
		if round >= maxConfirmRounds || !canElicit(req.Session) {
			return confirmText(resp), nil
		}
		ok, eerr := askConfirm(ctx, req.Session, cf)
		if eerr != nil {
			return confirmText(resp), nil
		}
		if !ok {
			return &core.Response{Text: "declined by user: " + cf.Command, IsError: true}, nil
		}
		in.ConfirmToken = cf.Token
		resp, err = h.eng.Run(ctx, c, in)
	}
	return resp, err
}

// confirmText renders a pending confirmation for an agent that must retry.
func confirmText(resp *core.Response) *core.Response {
	cf := resp.Confirm
	text := strings.TrimSpace(resp.Text)
	if !strings.Contains(text, cf.Token) {
		if text != "" {
			text += "\n"
		}
		text += fmt.Sprintf("needs confirmation: %s: %s\nretry the same call with confirm_token=%q to proceed",
			cf.Reason, cf.Command, cf.Token)
	}
	return &core.Response{Text: text, IsError: true, Data: resp.Data}
}

func canElicit(ss *mcp.ServerSession) bool {
	if ss == nil {
		return false
	}
	p := ss.InitializeParams()
	return p != nil && p.Capabilities != nil && p.Capabilities.Elicitation != nil
}

func askConfirm(ctx context.Context, ss *mcp.ServerSession, cf *core.ConfirmRequest) (bool, error) {
	res, err := ss.Elicit(ctx, &mcp.ElicitParams{
		Message: fmt.Sprintf("%s\n$ %s\nRun it anyway?", cf.Reason, cf.Command),
		RequestedSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"confirm": map[string]any{"type": "boolean", "title": "Run anyway"},
			},
			"required": []string{"confirm"},
		},
	})
	if err != nil {
		return false, err
	}
	if res.Action != "accept" {
		return false, nil
	}
	v, _ := res.Content["confirm"].(bool)
	return v, nil
}

// readFixed builds a handler for a fixed-URI resource backed by an engine call.
func (h *handlers) readFixed(call func(context.Context, core.Caller) (*core.Response, error)) mcp.ResourceHandler {
	return func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		resp, err := call(ctx, callerFrom(req.GetExtra()))
		return resourceResult(req.Params.URI, resp, err)
	}
}

func (h *handlers) readOutput(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	uri := req.Params.URI
	id, err := url.PathUnescape(strings.TrimPrefix(uri, uriOutput))
	if !strings.HasPrefix(uri, uriOutput) || err != nil || id == "" {
		return nil, mcp.ResourceNotFoundError(uri)
	}
	resp, err := h.eng.Output(ctx, callerFrom(req.GetExtra()), core.OutputRequest{ID: id})
	return resourceResult(uri, resp, err)
}

func resourceResult(uri string, resp *core.Response, err error) (*mcp.ReadResourceResult, error) {
	if err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && ce.Code == core.ErrNotFound {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		return nil, err
	}
	text := ""
	if resp != nil {
		text = resp.Text
	}
	return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: uri, MIMEType: "text/plain", Text: text}}}, nil
}

// runSchema is the input schema of the run tool. core.Cmd accepts either a
// plain string or an object, which reflection cannot express.
func runSchema() *jsonschema.Schema {
	obj := schemaFor[core.Cmd](nil)
	cmd := &jsonschema.Schema{AnyOf: []*jsonschema.Schema{{Type: "string"}, obj}}
	return schemaFor[core.RunRequest](map[reflect.Type]*jsonschema.Schema{reflect.TypeFor[core.Cmd](): cmd})
}

func schemaFor[T any](overrides map[reflect.Type]*jsonschema.Schema) *jsonschema.Schema {
	s, err := jsonschema.For[T](&jsonschema.ForOptions{TypeSchemas: overrides})
	if err != nil {
		panic(fmt.Sprintf("mcpserver: input schema for %T: %v", *new(T), err))
	}
	return s
}
