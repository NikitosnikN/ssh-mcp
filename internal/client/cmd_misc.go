package client

import (
	"context"
	"io"
	"slices"

	"github.com/urfave/cli/v3"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func (c *CLI) outCmd() *cli.Command {
	cmd := c.newCmd("out", "read, grep or jq a stored command output", "<id>", []cli.Flag{
		strFlag("grep", "keep lines matching this regexp"),
		intFlag("C", "context lines around grep matches"),
		strFlag("lines", "line range, e.g. 10-20"),
		strFlag("jq", "jq expression over JSON output"),
		strFlag("stream", "stdout, stderr or both"),
	}, nil)
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		o := c.common(cmd)
		if cmd.NArg() != 1 {
			return usageErr(cmd, "exactly one output id required")
		}
		req := core.OutputRequest{
			ID: cmd.Args().First(), Grep: cmd.String("grep"), Context: cmd.Int("C"),
			Lines: cmd.String("lines"), JQ: cmd.String("jq"), Stream: cmd.String("stream"),
		}
		resp, err := c.call(ctx, o, "output", req)
		return c.finish(o, resp, err)
	}
	return cmd
}

func (c *CLI) jobCmd() *cli.Command {
	cmd := c.newCmd("job", "read, wait for or kill a background job", "<id> read|wait|kill", []cli.Flag{
		strFlag("timeout", "wait timeout, e.g. 30s", "t"),
	}, nil)
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		o := c.common(cmd)
		if cmd.NArg() != 2 {
			return usageErr(cmd, "want <id> read|wait|kill")
		}
		id, action := cmd.Args().Get(0), cmd.Args().Get(1)
		if isJobAction(id) && !isJobAction(action) { // also accept `job read <id>`
			id, action = action, id
		}
		if !isJobAction(action) || action == "list" {
			return usageErr(cmd, "unknown job action %q", action)
		}
		resp, err := c.call(ctx, o, "job", core.JobRequest{
			Action: action, ID: id, Session: o.session, Timeout: cmd.String("timeout"),
		})
		return c.finish(o, resp, err)
	}
	return cmd
}

func isJobAction(s string) bool { return slices.Contains([]string{"read", "wait", "kill", "list"}, s) }

func (c *CLI) jobsCmd() *cli.Command {
	return c.newCmd("jobs", "list background jobs", "", nil,
		func(ctx context.Context, cmd *cli.Command, o *common) error {
			if cmd.NArg() != 0 {
				return usageErr(cmd, "unexpected argument %q", cmd.Args().First())
			}
			resp, err := c.call(ctx, o, "job", core.JobRequest{Action: "list", Session: o.session})
			return c.finish(o, resp, err)
		})
}

func (c *CLI) overviewCmd() *cli.Command {
	return c.newCmd("overview", "summarize a host or session", "<host> | -s <sid>", nil,
		func(ctx context.Context, cmd *cli.Command, o *common) error {
			req := core.OverviewRequest{Session: o.session}
			switch {
			case cmd.NArg() == 1:
				req.Host = cmd.Args().First()
			case cmd.NArg() == 0 && o.session != "":
			default:
				return usageErr(cmd, "want <host> (or -s <session>)")
			}
			resp, err := c.call(ctx, o, "overview", req)
			return c.finish(o, resp, err)
		})
}

func (c *CLI) sessionsCmd() *cli.Command {
	return c.simpleSession("sessions", "list open sessions", "list")
}

func (c *CLI) hostsCmd() *cli.Command {
	return c.simpleSession("hosts", "list configured hosts", "hosts")
}

func (c *CLI) simpleSession(name, usage, action string) *cli.Command {
	return c.newCmd(name, usage, "", nil,
		func(ctx context.Context, cmd *cli.Command, o *common) error {
			if cmd.NArg() != 0 {
				return usageErr(cmd, "unexpected argument %q", cmd.Args().First())
			}
			resp, err := c.call(ctx, o, "session", core.SessionRequest{Action: action})
			return c.finish(o, resp, err)
		})
}

func (c *CLI) sessionCmd() *cli.Command {
	cmd := c.newCmd("session", "open, close or change a session", "open|close|set ...", []cli.Flag{
		boolFlag("ro", "readonly policy", "readonly"),
		boolFlag("standard", "standard policy"),
		strFlag("cwd", "working directory"),
		envFlag("environment K=V (repeatable)"),
	}, nil)
	cmd.UsageText = "ssh-mcp session open <host> [--ro]\n" +
		"ssh-mcp session close <sid>\n" +
		"ssh-mcp session set <sid> [--ro|--standard] [--cwd d] [--env K=V ...]"
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		o := c.common(cmd)
		pos := cmd.Args().Slice()
		if len(pos) == 0 {
			return usageErr(cmd, "want open|close|set")
		}
		ro, standard := cmd.Bool("ro"), cmd.Bool("standard")
		if ro && standard {
			return usageErr(cmd, "--ro and --standard are mutually exclusive")
		}
		mode := ""
		switch {
		case ro:
			mode = core.ModeReadonly
		case standard:
			mode = core.ModeStandard
		}
		cwd := cmd.String("cwd")
		env, err := parseEnv(cmd.StringSlice("env"))
		if err != nil {
			return usageErr(cmd, "%v", err)
		}

		var req core.SessionRequest
		switch action, rest := pos[0], pos[1:]; action {
		case "open":
			if len(rest) != 1 {
				return usageErr(cmd, "open wants exactly one <host>")
			}
			req = core.SessionRequest{Action: "open", Host: rest[0], Mode: mode, Cwd: cwd, Env: env}
		case "close":
			if len(rest) != 1 {
				return usageErr(cmd, "close wants exactly one <sid>")
			}
			req = core.SessionRequest{Action: "close", Session: rest[0]}
		case "set":
			if len(rest) != 1 {
				return usageErr(cmd, "set wants exactly one <sid>")
			}
			if mode == "" && cwd == "" && env == nil {
				return usageErr(cmd, "set needs --ro/--standard, --cwd or --env")
			}
			req = core.SessionRequest{Action: "set", Session: rest[0], Mode: mode, Cwd: cwd, Env: env}
		default:
			return usageErr(cmd, "unknown action %q", action)
		}
		resp, err := c.call(ctx, o, "session", req)
		return c.finish(o, resp, err)
	}
	return cmd
}

func (c *CLI) policyCmd() *cli.Command {
	cmd := c.newCmd("policy", "check a command against the policy or show the rules", "check '<cmd>' | show [category]", []cli.Flag{
		strFlag("mode", "policy mode to evaluate (readonly|standard)"),
		boolFlag("sandbox", "evaluate as sandboxed"),
	}, nil)
	cmd.UsageText = "ssh-mcp policy check '<cmd>' [--mode m] [--sandbox]\n" +
		"ssh-mcp policy show [category]"
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		o := c.common(cmd)
		pos := cmd.Args().Slice()
		if len(pos) == 0 {
			return usageErr(cmd, "want check|show")
		}
		req := core.PolicyRequest{Mode: cmd.String("mode"), Sandbox: cmd.Bool("sandbox")}
		switch action, rest := pos[0], pos[1:]; action {
		case "check":
			if len(rest) != 1 {
				return usageErr(cmd, "check wants exactly one quoted command")
			}
			req.Action, req.Cmd = "check", rest[0]
		case "show":
			if len(rest) > 1 {
				return usageErr(cmd, "show wants at most one category")
			}
			req.Action = "show"
			if len(rest) == 1 {
				req.Category = rest[0]
			}
		default:
			return usageErr(cmd, "unknown action %q", action)
		}
		resp, err := c.call(ctx, o, "policy", req)
		return c.finish(o, resp, err)
	}
	return cmd
}

func (c *CLI) fsCmd() *cli.Command {
	cmd := c.newCmd("fs", "read and write remote files", "[host] read|ls|stat|write|patch ...", []cli.Flag{
		strFlag("lines", "line range for read, e.g. 1-50"),
		strFlag("mode", "file mode for write, e.g. 0644"),
		strFlag("old", "text to replace (patch)"),
		strFlag("new", "replacement text (patch)"),
	}, nil)
	cmd.UsageText = "ssh-mcp fs <host> read <path> [--lines a-b]\n" +
		"ssh-mcp fs <host> ls <path>\n" +
		"ssh-mcp fs <host> stat <paths...>\n" +
		"ssh-mcp fs <host> write <path> [--mode 0644]   (content from stdin)\n" +
		"ssh-mcp fs <host> patch <path> --old text --new text\n" +
		"(use -s <sid> instead of <host> inside a session)"
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		return c.doFS(ctx, cmd, c.common(cmd))
	}
	return cmd
}

func (c *CLI) doFS(ctx context.Context, cmd *cli.Command, o *common) error {
	pos := cmd.Args().Slice()
	req := core.FSRequest{Session: o.session}
	if len(pos) > 0 && !isFSAction(pos[0]) {
		req.Host, pos = pos[0], pos[1:]
	}
	if req.Host == "" && req.Session == "" {
		return usageErr(cmd, "host or -s <session> required")
	}
	if len(pos) == 0 || !isFSAction(pos[0]) {
		return usageErr(cmd, "want read|ls|stat|write|patch")
	}
	req.Action, pos = pos[0], pos[1:]
	switch req.Action {
	case "read":
		if len(pos) != 1 {
			return usageErr(cmd, "read wants one <path>")
		}
		req.Path, req.Lines = pos[0], cmd.String("lines")
	case "ls":
		if len(pos) != 1 {
			return usageErr(cmd, "ls wants one <path>")
		}
		req.Path = pos[0]
	case "stat":
		if len(pos) == 0 {
			return usageErr(cmd, "stat wants at least one <path>")
		}
		req.Paths = pos
	case "write":
		if len(pos) != 1 {
			return usageErr(cmd, "write wants one <path>; content comes from stdin")
		}
		data, err := io.ReadAll(c.Stdin)
		if err != nil {
			return fail(err)
		}
		req.Path, req.Content, req.Mode = pos[0], string(data), cmd.String("mode")
	case "patch":
		if len(pos) != 1 || cmd.String("old") == "" {
			return usageErr(cmd, "patch wants one <path> and --old/--new")
		}
		req.Path, req.Old, req.New = pos[0], cmd.String("old"), cmd.String("new")
	}
	resp, err := c.call(ctx, o, "fs", req)
	return c.finish(o, resp, err)
}

func isFSAction(s string) bool {
	return slices.Contains([]string{"read", "ls", "stat", "write", "patch"}, s)
}
