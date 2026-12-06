package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// cmdTrust: ssh-mcp trust <host>
//
// TODO: wire TrustFunc to sshpool (TOFU of the host key, operator-only).
func (c *CLI) cmdTrust(ctx context.Context, o *common, args []string) int {
	fs := newFlagSet("trust")
	o.register(fs)
	pos, code, ok := c.parse("trust", fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return c.usageErr("trust", "want exactly one <host>")
	}
	if TrustFunc == nil {
		fmt.Fprintln(c.Stderr, "ssh-mcp: trust: not implemented")
		return ExitFail
	}
	if err := TrustFunc(ctx, pos[0]); err != nil {
		if errors.Is(err, ErrNotImplemented) {
			fmt.Fprintln(c.Stderr, "ssh-mcp: trust: not implemented")
		} else {
			fmt.Fprintf(c.Stderr, "ssh-mcp: trust %s: %v\n", pos[0], err)
		}
		return ExitFail
	}
	fmt.Fprintf(c.Stdout, "trusted %s\n", pos[0])
	return ExitOK
}

// ErrNotImplemented may be returned by TrustFunc implementations.
var ErrNotImplemented = errors.New("not implemented")

var usages = map[string]string{
	"run": `usage: ssh-mcp run <host> 'cmd1' ['cmd2' ...] [flags]
  -s <sid>          use a session instead of a host (host then omitted)
  -p, --parallel    run the commands concurrently
  --fail-fast       stop at the first failing command
  --ro              run under the readonly policy
  -t <dur>          per-command timeout, e.g. 30s
  --cwd <dir>       working directory for this call
  --env K=V         extra environment (repeatable)
  --quiet           print output only for failed commands
  --bg              start as a background job
  --since-last      diff against the previous run of the same command
  --max-lines <n>   output lines per command
  --yes             auto-confirm denylisted commands
  --json            print the full JSON response`,
	"out":      `usage: ssh-mcp out <id> [--grep re] [-C n] [--lines a-b] [--jq expr] [--stream stdout|stderr|both]`,
	"job":      `usage: ssh-mcp job <id> read|wait|kill [--timeout d]`,
	"jobs":     `usage: ssh-mcp jobs [-s sid]`,
	"overview": `usage: ssh-mcp overview <host>`,
	"sessions": `usage: ssh-mcp sessions`,
	"session": `usage: ssh-mcp session open <host> [--ro]
       ssh-mcp session close <sid>
       ssh-mcp session set <sid> [--ro|--standard] [--cwd d] [--env K=V ...]`,
	"hosts": `usage: ssh-mcp hosts`,
	"policy": `usage: ssh-mcp policy check '<cmd>' [--mode m] [--sandbox]
       ssh-mcp policy show [category]`,
	"fs": `usage: ssh-mcp fs <host> read <path> [--lines a-b]
       ssh-mcp fs <host> ls <path>
       ssh-mcp fs <host> stat <paths...>
       ssh-mcp fs <host> write <path> [--mode 0644]   (content from stdin)
       ssh-mcp fs <host> patch <path> --old text --new text`,
	"trust": `usage: ssh-mcp trust <host>`,
}

func usageFor(cmd string) string {
	if u, ok := usages[cmd]; ok {
		return u
	}
	return helpText()
}

func helpText() string {
	var b strings.Builder
	b.WriteString(`ssh-mcp - long-lived SSH sessions for AI agents (MCP server + CLI client)

usage: ssh-mcp [--url u] [--no-autostart] [-s sid] <command> [args]

commands:
  serve [--config f] [--listen addr] [--tls-cert f --tls-key f] [--detach]
  run <host> 'cmd'... [-p] [--fail-fast] [--ro] [-t 30s] [--yes] [--json]
  out <id> [--grep re] [-C n] [--lines a-b] [--jq expr]
  job <id> read|wait|kill      jobs
  overview <host>
  sessions                     session open|close|set ...
  hosts
  policy check '<cmd>' | show [category]
  fs <host> read|ls|stat|write|patch ...
  trust <host>
  version

environment: SSH_MCP_URL (default ` + DefaultURL + `), SSH_MCP_TOKEN,
  SSH_MCP_SESSION, SSH_MCP_NO_AUTOSTART=1
exit codes: 0 ok, 1 command failed, 2 usage/transport error
Run 'ssh-mcp <command> -h' for details.`)
	return b.String()
}
