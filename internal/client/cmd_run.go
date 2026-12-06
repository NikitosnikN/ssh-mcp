package client

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// maxConfirmRounds bounds automatic confirm retries for one invocation.
const maxConfirmRounds = 3

// runCmd: ssh-mcp run [host] 'cmd' ... [flags]
//
// With a session (-s / SSH_MCP_SESSION) every positional is a command; use
// --host to name a host explicitly in that case.
func (c *CLI) runCmd() *cli.Command {
	cmd := c.newCmd("run", "run commands on a host or in a session",
		"<host> 'cmd'... | -s <sid> 'cmd'...", []cli.Flag{
			strFlag("host", "host name (alternative to the first positional)"),
			boolFlag("parallel", "run the commands concurrently", "p"),
			boolFlag("fail-fast", "stop at the first failing command"),
			boolFlag("ro", "run under the readonly policy", "readonly"),
			strFlag("timeout", "per-command timeout, e.g. 30s", "t"),
			strFlag("total-timeout", "timeout for the whole call"),
			strFlag("cwd", "working directory for this call"),
			envFlag("extra environment K=V (repeatable)"),
			boolFlag("quiet", "print output only for failed commands"),
			boolFlag("bg", "start as a background job"),
			boolFlag("since-last", "diff against the previous run of the same command"),
			intFlag("max-lines", "output lines per command"),
			intFlag("budget", "output budget in tokens"),
			boolFlag("raw", "do not post-process output"),
			boolFlag("yes", "auto-confirm denylisted commands", "y"),
		}, nil)
	cmd.UsageText = "ssh-mcp run <host> 'cmd1' ['cmd2' ...] [options]\n" +
		"ssh-mcp run -s <sid> 'cmd1' ['cmd2' ...] [options]"
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		return c.doRun(ctx, cmd, c.common(cmd))
	}
	return cmd
}

func (c *CLI) doRun(ctx context.Context, cmd *cli.Command, o *common) error {
	host, pos := cmd.String("host"), cmd.Args().Slice()
	if host == "" && o.session == "" && len(pos) > 0 {
		host, pos = pos[0], pos[1:]
	}
	if host == "" && o.session == "" {
		return usageErr(cmd, "host or -s <session> required")
	}
	if len(pos) == 0 {
		return usageErr(cmd, "at least one command required")
	}
	env, err := parseEnv(cmd.StringSlice("env"))
	if err != nil {
		return usageErr(cmd, "%v", err)
	}

	req := core.RunRequest{
		Host: host, Session: o.session,
		Parallel: cmd.Bool("parallel"), Timeout: cmd.String("timeout"),
		TotalTimeout: cmd.String("total-timeout"), Cwd: cmd.String("cwd"), Env: env,
		MaxLines: cmd.Int("max-lines"), Quiet: cmd.Bool("quiet"), Readonly: cmd.Bool("ro"),
		Background: cmd.Bool("bg"), SinceLast: cmd.Bool("since-last"),
		BudgetTokens: cmd.Int("budget"), Raw: cmd.Bool("raw"),
	}
	if cmd.Bool("fail-fast") {
		req.OnError = core.OnErrorFailFast
	}
	for _, p := range pos {
		req.Cmds = append(req.Cmds, core.Cmd{Cmd: p})
	}

	resp, err := c.call(ctx, o, "run", req)
	yes := cmd.Bool("yes")
	for round := 0; err == nil && resp.Confirm != nil && round < maxConfirmRounds; round++ {
		cf := resp.Confirm
		approve := yes
		if !approve && c.terminal() {
			approve = c.askYesNo(fmt.Sprintf("%s\n  $ %s\nRun anyway? [y/N] ", cf.Reason, cf.Command))
		}
		if !approve {
			break
		}
		req.ConfirmToken = cf.Token
		resp, err = c.call(ctx, o, "run", req)
	}
	if err == nil && resp.Confirm != nil {
		// Not approved: show the denial plus how to proceed, fail.
		c.printResponse(o, resp)
		fmt.Fprintf(c.Stderr, "ssh-mcp: needs confirmation (%s): %s\nre-run with --yes to proceed\n",
			resp.Confirm.Reason, resp.Confirm.Command)
		return cli.Exit("", ExitFail)
	}
	return c.finish(o, resp, err)
}

// askYesNo prompts on stderr and reads one line from stdin.
func (c *CLI) askYesNo(prompt string) bool {
	fmt.Fprint(c.Stderr, prompt)
	line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

// parseEnv turns K=V items into a map.
func parseEnv(items []string) (map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	m := make(map[string]string, len(items))
	for _, it := range items {
		k, v, ok := strings.Cut(it, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid --env %q, want K=V", it)
		}
		m[k] = v
	}
	return m, nil
}
