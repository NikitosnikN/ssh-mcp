package client

import (
	"context"
	"io"
	"slices"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// cmdOut: ssh-mcp out <id> [--grep re] [-C n] [--lines a-b] [--jq expr] [--stream s]
func (c *CLI) cmdOut(ctx context.Context, o *common, args []string) int {
	fs := newFlagSet("out")
	o.register(fs)
	var req core.OutputRequest
	fs.StringVar(&req.Grep, "grep", "", "")
	fs.IntVar(&req.Context, "C", 0, "")
	fs.StringVar(&req.Lines, "lines", "", "")
	fs.StringVar(&req.JQ, "jq", "", "")
	fs.StringVar(&req.Stream, "stream", "", "")
	pos, code, ok := c.parse("out", fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return c.usageErr("out", "exactly one output id required")
	}
	req.ID = pos[0]
	resp, err := c.call(ctx, o, "output", req)
	return c.finish(o, resp, err)
}

// cmdJob: ssh-mcp job <id> read|wait|kill [--timeout d]
func (c *CLI) cmdJob(ctx context.Context, o *common, args []string) int {
	fs := newFlagSet("job")
	o.register(fs)
	var timeout string
	fs.StringVar(&timeout, "timeout", "", "")
	fs.StringVar(&timeout, "t", "", "")
	pos, code, ok := c.parse("job", fs, args)
	if !ok {
		return code
	}
	if len(pos) != 2 {
		return c.usageErr("job", "want <id> read|wait|kill")
	}
	id, action := pos[0], pos[1]
	if isJobAction(id) && !isJobAction(action) { // also accept `job read <id>`
		id, action = action, id
	}
	if !isJobAction(action) || action == "list" {
		return c.usageErr("job", "unknown job action %q", action)
	}
	resp, err := c.call(ctx, o, "job", core.JobRequest{Action: action, ID: id, Session: o.session, Timeout: timeout})
	return c.finish(o, resp, err)
}

func isJobAction(s string) bool { return slices.Contains([]string{"read", "wait", "kill", "list"}, s) }

// cmdJobs: ssh-mcp jobs [-s sid]
func (c *CLI) cmdJobs(ctx context.Context, o *common, args []string) int {
	fs := newFlagSet("jobs")
	o.register(fs)
	pos, code, ok := c.parse("jobs", fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		return c.usageErr("jobs", "unexpected argument %q", pos[0])
	}
	resp, err := c.call(ctx, o, "job", core.JobRequest{Action: "list", Session: o.session})
	return c.finish(o, resp, err)
}

// cmdOverview: ssh-mcp overview [host]
func (c *CLI) cmdOverview(ctx context.Context, o *common, args []string) int {
	fs := newFlagSet("overview")
	o.register(fs)
	pos, code, ok := c.parse("overview", fs, args)
	if !ok {
		return code
	}
	req := core.OverviewRequest{Session: o.session}
	switch {
	case len(pos) == 1:
		req.Host = pos[0]
	case len(pos) == 0 && o.session != "":
	default:
		return c.usageErr("overview", "want <host> (or -s <session>)")
	}
	resp, err := c.call(ctx, o, "overview", req)
	return c.finish(o, resp, err)
}

// cmdSessions: ssh-mcp sessions
func (c *CLI) cmdSessions(ctx context.Context, o *common, args []string) int {
	return c.simpleSession(ctx, o, "sessions", args, "list")
}

// cmdHosts: ssh-mcp hosts
func (c *CLI) cmdHosts(ctx context.Context, o *common, args []string) int {
	return c.simpleSession(ctx, o, "hosts", args, "hosts")
}

func (c *CLI) simpleSession(ctx context.Context, o *common, name string, args []string, action string) int {
	fs := newFlagSet(name)
	o.register(fs)
	pos, code, ok := c.parse(name, fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		return c.usageErr(name, "unexpected argument %q", pos[0])
	}
	resp, err := c.call(ctx, o, "session", core.SessionRequest{Action: action})
	return c.finish(o, resp, err)
}

// cmdSession: ssh-mcp session open|close|set ...
func (c *CLI) cmdSession(ctx context.Context, o *common, args []string) int {
	fs := newFlagSet("session")
	o.register(fs)
	var ro, standard bool
	var cwd string
	var envs stringList
	fs.BoolVar(&ro, "ro", false, "")
	fs.BoolVar(&ro, "readonly", false, "")
	fs.BoolVar(&standard, "standard", false, "")
	fs.StringVar(&cwd, "cwd", "", "")
	fs.Var(&envs, "env", "")
	pos, code, ok := c.parse("session", fs, args)
	if !ok {
		return code
	}
	if len(pos) == 0 {
		return c.usageErr("session", "want open|close|set")
	}
	if ro && standard {
		return c.usageErr("session", "--ro and --standard are mutually exclusive")
	}
	mode := ""
	switch {
	case ro:
		mode = core.ModeReadonly
	case standard:
		mode = core.ModeStandard
	}
	env, err := parseEnv(envs)
	if err != nil {
		return c.usageErr("session", "%v", err)
	}

	var req core.SessionRequest
	switch action, rest := pos[0], pos[1:]; action {
	case "open":
		if len(rest) != 1 {
			return c.usageErr("session", "open wants exactly one <host>")
		}
		req = core.SessionRequest{Action: "open", Host: rest[0], Mode: mode, Cwd: cwd, Env: env}
	case "close":
		if len(rest) != 1 {
			return c.usageErr("session", "close wants exactly one <sid>")
		}
		req = core.SessionRequest{Action: "close", Session: rest[0]}
	case "set":
		if len(rest) != 1 {
			return c.usageErr("session", "set wants exactly one <sid>")
		}
		if mode == "" && cwd == "" && env == nil {
			return c.usageErr("session", "set needs --ro/--standard, --cwd or --env")
		}
		req = core.SessionRequest{Action: "set", Session: rest[0], Mode: mode, Cwd: cwd, Env: env}
	default:
		return c.usageErr("session", "unknown action %q", action)
	}
	resp, err := c.call(ctx, o, "session", req)
	return c.finish(o, resp, err)
}

// cmdPolicy: ssh-mcp policy check '<cmd>' [--mode m] [--sandbox] | show [category]
func (c *CLI) cmdPolicy(ctx context.Context, o *common, args []string) int {
	fs := newFlagSet("policy")
	o.register(fs)
	var req core.PolicyRequest
	fs.StringVar(&req.Mode, "mode", "", "")
	fs.BoolVar(&req.Sandbox, "sandbox", false, "")
	pos, code, ok := c.parse("policy", fs, args)
	if !ok {
		return code
	}
	if len(pos) == 0 {
		return c.usageErr("policy", "want check|show")
	}
	switch action, rest := pos[0], pos[1:]; action {
	case "check":
		if len(rest) != 1 {
			return c.usageErr("policy", "check wants exactly one quoted command")
		}
		req.Action, req.Cmd = "check", rest[0]
	case "show":
		if len(rest) > 1 {
			return c.usageErr("policy", "show wants at most one category")
		}
		req.Action = "show"
		if len(rest) == 1 {
			req.Category = rest[0]
		}
	default:
		return c.usageErr("policy", "unknown action %q", action)
	}
	resp, err := c.call(ctx, o, "policy", req)
	return c.finish(o, resp, err)
}

// cmdFS: ssh-mcp fs [host] read|ls|stat|write|patch ...
func (c *CLI) cmdFS(ctx context.Context, o *common, args []string) int {
	fs := newFlagSet("fs")
	o.register(fs)
	var lines, mode, oldS, newS string
	fs.StringVar(&lines, "lines", "", "")
	fs.StringVar(&mode, "mode", "", "")
	fs.StringVar(&oldS, "old", "", "")
	fs.StringVar(&newS, "new", "", "")
	pos, code, ok := c.parse("fs", fs, args)
	if !ok {
		return code
	}
	req := core.FSRequest{Session: o.session}
	if len(pos) > 0 && !isFSAction(pos[0]) {
		req.Host, pos = pos[0], pos[1:]
	}
	if req.Host == "" && req.Session == "" {
		return c.usageErr("fs", "host or -s <session> required")
	}
	if len(pos) == 0 || !isFSAction(pos[0]) {
		return c.usageErr("fs", "want read|ls|stat|write|patch")
	}
	req.Action, pos = pos[0], pos[1:]
	switch req.Action {
	case "read":
		if len(pos) != 1 {
			return c.usageErr("fs", "read wants one <path>")
		}
		req.Path, req.Lines = pos[0], lines
	case "ls":
		if len(pos) != 1 {
			return c.usageErr("fs", "ls wants one <path>")
		}
		req.Path = pos[0]
	case "stat":
		if len(pos) == 0 {
			return c.usageErr("fs", "stat wants at least one <path>")
		}
		req.Paths = pos
	case "write":
		if len(pos) != 1 {
			return c.usageErr("fs", "write wants one <path>; content comes from stdin")
		}
		data, err := io.ReadAll(c.Stdin)
		if err != nil {
			return c.fail(err)
		}
		req.Path, req.Content, req.Mode = pos[0], string(data), mode
	case "patch":
		if len(pos) != 1 || oldS == "" {
			return c.usageErr("fs", "patch wants one <path> and --old/--new")
		}
		req.Path, req.Old, req.New = pos[0], oldS, newS
	}
	resp, err := c.call(ctx, o, "fs", req)
	return c.finish(o, resp, err)
}

func isFSAction(s string) bool {
	return slices.Contains([]string{"read", "ls", "stat", "write", "patch"}, s)
}
