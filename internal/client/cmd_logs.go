package client

import (
	"context"

	"github.com/urfave/cli/v3"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const logsUsage = `ssh-mcp logs [<host>] (--unit U | --file F | --docker C | --journal) [options]
ssh-mcp logs -s <sid> (--unit U | ...) [options]

Summarizes logs: similar lines are clustered into templates with counts
("×312 W sshd: Connection reset by <IP> port <NUM>"), so a noisy log costs a
few hundred tokens. The raw text stays available as the printed out:ID.

Examples:
  ssh-mcp logs prod --unit nginx --since 1h --level warn
  ssh-mcp logs prod --file /var/log/auth.log -n 5000 --grep 'Failed|Invalid'
  ssh-mcp logs prod --docker api --since 10m --new      # only lines since the last call
  ssh-mcp logs -s s1 --journal --level err --raw
Exit codes: 0 ok (also when there are no lines), 1 error, 2 usage/transport error.`

// logsCmd: ssh-mcp logs [host] --unit U | --file F | --docker C | --journal
func (c *CLI) logsCmd() *cli.Command {
	cmd := c.newCmd("logs", "summarize journal, file or docker logs", "[<host>]", []cli.Flag{
		strFlag("host", "host name (alternative to the positional)"),
		strFlag("unit", "systemd unit (journalctl -u)", "u"),
		strFlag("file", "log file path", "f"),
		strFlag("docker", "container name or id", "d"),
		boolFlag("journal", "the whole system journal", "j"),
		strFlag("since", "10m, 2h, 1d, RFC 3339 or boot"),
		strFlag("level", "minimum level: debug, info, warn, error, crit", "l"),
		strFlag("grep", "ERE filter applied on the host", "g"),
		intFlag("n", "lines to scan (default 2000, max 20000)", "lines"),
		boolFlag("new", "only lines since the previous call for this source", "since-last"),
		boolFlag("raw", "no clustering: the shaped tail"),
		boolFlag("no-group", "do not cluster similar lines"),
		intFlag("max-templates", "templates to show"),
		intFlag("budget", "output budget in tokens"),
		strFlag("sort", "severity (default), count or time"),
	}, nil)
	cmd.UsageText = logsUsage
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		o := c.common(cmd)
		host, pos := cmd.String("host"), cmd.Args().Slice()
		if host == "" && o.session == "" && len(pos) > 0 {
			host, pos = pos[0], pos[1:]
		}
		if len(pos) > 0 {
			return usageErr(cmd, "unexpected argument %q", pos[0])
		}
		if host == "" && o.session == "" {
			return usageErr(cmd, "host or -s <session> required")
		}
		req := core.LogsRequest{
			Host: host, Session: o.session,
			Unit: cmd.String("unit"), File: cmd.String("file"), Docker: cmd.String("docker"),
			Journal: cmd.Bool("journal"), Since: cmd.String("since"), Lines: cmd.Int("n"),
			Level: cmd.String("level"), Grep: cmd.String("grep"),
			Raw: cmd.Bool("raw"), SinceLast: cmd.Bool("new"),
			MaxTemplates: cmd.Int("max-templates"), BudgetTokens: cmd.Int("budget"), Sort: cmd.String("sort"),
		}
		if cmd.Bool("no-group") {
			off := false
			req.Group = &off
		}
		if n := countSources(req); n != 1 {
			return usageErr(cmd, "exactly one of --unit, --file, --docker, --journal is required (got %d)", n)
		}
		resp, err := c.call(ctx, o, "logs", req)
		return c.finish(o, resp, err)
	}
	return cmd
}

func countSources(r core.LogsRequest) int {
	n := 0
	for _, set := range []bool{r.Unit != "", r.File != "", r.Docker != "", r.Journal} {
		if set {
			n++
		}
	}
	return n
}
