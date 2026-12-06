package client

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// maxConfirmRounds bounds automatic confirm retries for one invocation.
const maxConfirmRounds = 3

// cmdRun: ssh-mcp run [host] 'cmd' ... [flags]
//
// With a session (-s / SSH_MCP_SESSION) every positional is a command; use
// --host to name a host explicitly in that case.
func (c *CLI) cmdRun(ctx context.Context, o *common, args []string) int {
	fs := newFlagSet("run")
	o.register(fs)
	var (
		parallel, failFast, ro, quiet, bg, sinceLast, yes, raw bool
		timeout, total, cwd, host                              string
		maxLines, budget                                       int
		envs                                                   stringList
	)
	fs.BoolVar(&parallel, "p", false, "")
	fs.BoolVar(&parallel, "parallel", false, "")
	fs.BoolVar(&failFast, "fail-fast", false, "")
	fs.BoolVar(&ro, "ro", false, "")
	fs.BoolVar(&ro, "readonly", false, "")
	fs.StringVar(&timeout, "t", "", "")
	fs.StringVar(&timeout, "timeout", "", "")
	fs.StringVar(&total, "total-timeout", "", "")
	fs.StringVar(&cwd, "cwd", "", "")
	fs.StringVar(&host, "host", "", "")
	fs.BoolVar(&quiet, "quiet", false, "")
	fs.BoolVar(&bg, "bg", false, "")
	fs.BoolVar(&sinceLast, "since-last", false, "")
	fs.BoolVar(&raw, "raw", false, "")
	fs.BoolVar(&yes, "yes", false, "")
	fs.BoolVar(&yes, "y", false, "")
	fs.IntVar(&maxLines, "max-lines", 0, "")
	fs.IntVar(&budget, "budget", 0, "")
	fs.Var(&envs, "env", "")
	pos, code, ok := c.parse("run", fs, args)
	if !ok {
		return code
	}

	if host == "" && o.session == "" && len(pos) > 0 {
		host, pos = pos[0], pos[1:]
	}
	if host == "" && o.session == "" {
		return c.usageErr("run", "host or -s <session> required")
	}
	if len(pos) == 0 {
		return c.usageErr("run", "at least one command required")
	}
	env, err := parseEnv(envs)
	if err != nil {
		return c.usageErr("run", "%v", err)
	}

	req := core.RunRequest{
		Host: host, Session: o.session,
		Parallel: parallel, Timeout: timeout, TotalTimeout: total, Cwd: cwd, Env: env,
		MaxLines: maxLines, Quiet: quiet, Readonly: ro, Background: bg, SinceLast: sinceLast,
		BudgetTokens: budget, Raw: raw,
	}
	if failFast {
		req.OnError = core.OnErrorFailFast
	}
	for _, p := range pos {
		req.Cmds = append(req.Cmds, core.Cmd{Cmd: p})
	}

	resp, err := c.call(ctx, o, "run", req)
	for round := 0; err == nil && resp.Confirm != nil; round++ {
		if round >= maxConfirmRounds {
			break
		}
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
		return ExitFail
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
