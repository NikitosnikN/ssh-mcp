// Package core defines the transport-independent API of ssh-mcp.
//
// MCP tools (/mcp), REST endpoints (/api/v1) and the CLI client all use the
// request types below. Every engine call returns a Response whose Text field
// is the compact, token-efficient rendering sent to agents; Data carries the
// structured form for `--json` / REST consumers.
package core

import (
	"context"
	"encoding/json"
	"fmt"
)

// Engine is implemented by the core engine and consumed by transports.
type Engine interface {
	Run(ctx context.Context, c Caller, req RunRequest) (*Response, error)
	Output(ctx context.Context, c Caller, req OutputRequest) (*Response, error)
	Job(ctx context.Context, c Caller, req JobRequest) (*Response, error)
	FS(ctx context.Context, c Caller, req FSRequest) (*Response, error)
	Overview(ctx context.Context, c Caller, req OverviewRequest) (*Response, error)
	Session(ctx context.Context, c Caller, req SessionRequest) (*Response, error)
	Policy(ctx context.Context, c Caller, req PolicyRequest) (*Response, error)
	Wait(ctx context.Context, c Caller, req WaitRequest) (*Response, error)
	Logs(ctx context.Context, c Caller, req LogsRequest) (*Response, error)
	Host(ctx context.Context, c Caller, req HostRequest) (*Response, error)
	Copy(ctx context.Context, c Caller, req CopyRequest) (*Response, error)
	Forward(ctx context.Context, c Caller, req ForwardRequest) (*Response, error)
}

// Caller identifies who is calling. Namespace isolates sessions between
// bearer tokens; it is "" for the unauthenticated local server.
type Caller struct {
	Namespace string `json:"namespace,omitempty"`
	Client    string `json:"client,omitempty"` // "mcp", "cli", user agent, ...
	// MaxMode caps the mode allowed for this caller ("" = no cap).
	MaxMode string `json:"max_mode,omitempty"`
	// Hosts limits which host aliases the caller may use (nil = all).
	Hosts []string `json:"hosts,omitempty"`
}

// Response is returned by every engine call.
type Response struct {
	Text    string          `json:"text"`
	Data    any             `json:"data,omitempty"`
	IsError bool            `json:"is_error,omitempty"`
	Failed  bool            `json:"failed,omitempty"` // a command ran and failed (exit != 0, timeout, expect); the CLI exits 1
	Confirm *ConfirmRequest `json:"confirm,omitempty"`
}

// ConfirmRequest is set when a standard-mode command hit the denylist.
// Transports either ask the user (MCP elicitation / CLI prompt) and retry
// with RunRequest.ConfirmToken = Token, or surface the denial to the agent.
type ConfirmRequest struct {
	Token   string `json:"token"`
	Reason  string `json:"reason"`
	Command string `json:"command"`
}

// Error codes for engine errors; transports map them to HTTP statuses.
const (
	ErrBadRequest = "bad_request"
	ErrNotFound   = "not_found"
	ErrForbidden  = "forbidden"
	ErrInternal   = "internal"
)

// Error is a typed engine error.
type Error struct {
	Code string `json:"code"`
	Msg  string `json:"message"`
}

func (e *Error) Error() string { return e.Msg }

func Errf(code, format string, args ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// Expect holds assertions evaluated against a command's result.
type Expect struct {
	Exit        *int   `json:"exit,omitempty" jsonschema:"expected exit code"`
	Contains    string `json:"contains,omitempty" jsonschema:"stdout must contain"`
	NotContains string `json:"not_contains,omitempty" jsonschema:"stdout must not contain"`
	JQ          string `json:"jq,omitempty" jsonschema:"jq expression over stdout JSON that must be true"`
}

// Cmd is a single batch step. In JSON it is either a plain string or an object.
type Cmd struct {
	Cmd     string  `json:"cmd"`
	ID      string  `json:"id,omitempty"`
	Expect  *Expect `json:"expect,omitempty"`
	JQ      string  `json:"jq,omitempty"`
	Timeout string  `json:"timeout,omitempty"`
}

func (c *Cmd) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*c = Cmd{Cmd: s}
		return nil
	}
	type plain Cmd
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return fmt.Errorf("cmds item must be a string or {cmd,...} object: %w", err)
	}
	*c = Cmd(p)
	return nil
}

// MarshalJSON emits a plain string when only Cmd is set.
func (c Cmd) MarshalJSON() ([]byte, error) {
	if c.ID == "" && c.Expect == nil && c.JQ == "" && c.Timeout == "" {
		return json.Marshal(c.Cmd)
	}
	type plain Cmd
	return json.Marshal(plain(c))
}

// On-error policies.
const (
	OnErrorContinue = "continue"
	OnErrorFailFast = "fail_fast"
)

// Modes.
const (
	ModeStandard = "standard"
	ModeReadonly = "readonly"
	ModeFull     = "full"
)

type RunRequest struct {
	Host         string            `json:"host,omitempty" jsonschema:"host alias (uses its default session)"`
	Session      string            `json:"session,omitempty" jsonschema:"session id, e.g. s1"`
	Cmds         []Cmd             `json:"cmds" jsonschema:"commands: strings or {cmd,id,expect,jq,timeout}"`
	Parallel     bool              `json:"parallel,omitempty"`
	OnError      string            `json:"on_error,omitempty" jsonschema:"continue (default) | fail_fast"`
	Timeout      string            `json:"timeout,omitempty" jsonschema:"per command, e.g. 30s"`
	TotalTimeout string            `json:"total_timeout,omitempty"`
	Cwd          string            `json:"cwd,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	MaxLines     int               `json:"max_lines,omitempty"`
	Quiet        bool              `json:"quiet,omitempty" jsonschema:"print output only for failed commands"`
	Expect       *Expect           `json:"expect,omitempty" jsonschema:"applies to every command without its own expect"`
	Readonly     bool              `json:"readonly,omitempty" jsonschema:"run this call under the readonly policy"`
	Background   bool              `json:"background,omitempty" jsonschema:"start as a job; read with the job tool"`
	SinceLast    bool              `json:"since_last,omitempty" jsonschema:"return a diff against the previous run of the same command"`
	BudgetTokens int               `json:"budget_tokens,omitempty"`
	ConfirmToken string            `json:"confirm_token,omitempty" jsonschema:"token from a previous confirmation request"`
	Raw          bool              `json:"raw,omitempty" jsonschema:"disable shaping/compaction"`
}

type OutputRequest struct {
	ID      string `json:"id" jsonschema:"output id, e.g. o12"`
	Grep    string `json:"grep,omitempty" jsonschema:"regexp to filter lines"`
	Context int    `json:"context,omitempty" jsonschema:"lines of context around grep matches"`
	Lines   string `json:"lines,omitempty" jsonschema:"line range, e.g. 200-260 or -50 (last 50)"`
	JQ      string `json:"jq,omitempty" jsonschema:"jq expression over JSON output"`
	Stream  string `json:"stream,omitempty" jsonschema:"stdout (default) | stderr | both"`
}

type JobRequest struct {
	Action  string `json:"action" jsonschema:"read | wait | kill | list"`
	ID      string `json:"id,omitempty" jsonschema:"job id, e.g. j3"`
	Session string `json:"session,omitempty"`
	Timeout string `json:"timeout,omitempty" jsonschema:"for wait"`
}

type FSRequest struct {
	Action  string   `json:"action" jsonschema:"read | ls | stat | write | patch"`
	Host    string   `json:"host,omitempty"`
	Session string   `json:"session,omitempty"`
	Path    string   `json:"path,omitempty"`
	Paths   []string `json:"paths,omitempty" jsonschema:"for stat"`
	Lines   string   `json:"lines,omitempty" jsonschema:"for read, e.g. 1-200"`
	Content string   `json:"content,omitempty" jsonschema:"for write"`
	Old     string   `json:"old,omitempty" jsonschema:"for patch: exact text to replace"`
	New     string   `json:"new,omitempty" jsonschema:"for patch: replacement"`
	Mode    string   `json:"mode,omitempty" jsonschema:"file mode for write, e.g. 0644"`
}

type OverviewRequest struct {
	Host    string `json:"host,omitempty"`
	Session string `json:"session,omitempty"`
}

type SessionRequest struct {
	Action  string            `json:"action" jsonschema:"open | list | close | set | hosts"`
	Host    string            `json:"host,omitempty"`
	Session string            `json:"session,omitempty"`
	Mode    string            `json:"mode,omitempty" jsonschema:"standard | readonly"`
	Cwd     string            `json:"cwd,omitempty"`
	Env     map[string]string `json:"env,omitempty" jsonschema:"set env vars; empty value unsets"`
}

type PolicyRequest struct {
	Action   string `json:"action,omitempty" jsonschema:"check (default) | show"`
	Cmd      string `json:"cmd,omitempty"`
	Mode     string `json:"mode,omitempty" jsonschema:"mode to check against (default readonly)"`
	Sandbox  bool   `json:"sandbox,omitempty" jsonschema:"assume bwrap is active"`
	Category string `json:"category,omitempty" jsonschema:"for show"`
}
