package client

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const forwardUsage = `ssh-mcp forward <host> <spec>          open a local forward (ssh -L)
ssh-mcp forward <host> -R <spec>       open a reverse forward (ssh -R)
ssh-mcp forward <preset>               open a forward from the config
ssh-mcp forward [list] [<host>]        status of open forwards
ssh-mcp forward close <id>|all

Local spec (listen here, connect from the host):
  5432                     127.0.0.1:5432 → localhost:5432 (another free
                           local port if 5432 is taken)
  15432:5432               127.0.0.1:15432 → localhost:5432
  15432:db:5432            127.0.0.1:15432 → db:5432 (as seen from the host)
  0.0.0.0:15432:db:5432    listen on all interfaces
Reverse spec (listen on the host, connect here):
  8080                     host localhost:8080 → 127.0.0.1:8080
  8080:3000                host localhost:8080 → 127.0.0.1:3000
  8080:10.0.0.7:3000       host localhost:8080 → 10.0.0.7:3000
  0.0.0.0:8080:localhost:3000

Forwards live in the server until closed and reconnect with backoff when
the SSH connection drops; the local port stays the same. The status line
shows the state (up, reconnecting, failed), connections and traffic.

Examples:
  ssh-mcp forward prod 5432
  ssh-mcp forward prod 8443:grafana.internal:3000
  ssh-mcp forward prod -R 9000:3000
  ssh-mcp forward list
  ssh-mcp forward close f2
Exit codes: 0 ok, 1 error, 2 usage/transport error.`

func (c *CLI) forwardCmd() *cli.Command {
	cmd := c.newCmd("forward", "TCP port forwards that reconnect on their own", "<host> <spec> | list | close <id>", []cli.Flag{
		boolFlag("reverse", "reverse forward: listen on the host (ssh -R)", "R"),
		boolFlag("local", "local forward (the default; accepted for ssh habits)", "L"),
	}, nil)
	cmd.Aliases = []string{"fwd"}
	cmd.UsageText = forwardUsage
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		o := c.common(cmd)
		pos := cmd.Args().Slice()
		reverse := cmd.Bool("reverse")
		if reverse && cmd.Bool("local") {
			return usageErr(cmd, "-L and -R are mutually exclusive")
		}
		req := core.ForwardRequest{Session: o.session}
		action := ""
		if len(pos) > 0 {
			action = pos[0]
		}
		switch action {
		case "", "list", "ls":
			if len(pos) > 2 {
				return usageErr(cmd, "list wants at most one <host>")
			}
			req.Action = core.ForwardList
			if len(pos) == 2 {
				req.Host = pos[1]
			}
		case "close", "rm":
			if len(pos) < 2 || len(pos) > 3 {
				return usageErr(cmd, "close wants <id> or all [<host>]")
			}
			req.Action, req.ID = core.ForwardClose, pos[1]
			if len(pos) == 3 {
				req.Host = pos[2]
			}
		default:
			if action == "open" {
				pos = pos[1:]
			}
			req.Action = core.ForwardOpen
			switch {
			case len(pos) == 1 && o.session == "":
				req.Name = pos[0]
			case len(pos) == 1:
				if err := parseForwardSpec(&req, pos[0], reverse); err != nil {
					return usageErr(cmd, "%v", err)
				}
			case len(pos) == 2:
				req.Host = pos[0]
				if err := parseForwardSpec(&req, pos[1], reverse); err != nil {
					return usageErr(cmd, "%v", err)
				}
			default:
				return usageErr(cmd, "want <host> <spec> or <preset>")
			}
		}
		resp, err := c.call(ctx, o, "forward", req)
		return c.finish(o, resp, err)
	}
	return cmd
}

// splitSpec splits an ssh forward spec on ":", keeping [IPv6] literals whole.
func splitSpec(s string) ([]string, error) {
	var parts []string
	for s != "" {
		if strings.HasPrefix(s, "[") {
			end := strings.Index(s, "]")
			if end < 0 {
				return nil, fmt.Errorf("unclosed [ in %q", s)
			}
			parts = append(parts, s[1:end])
			s = s[end+1:]
			if s != "" && !strings.HasPrefix(s, ":") {
				return nil, fmt.Errorf("want ':' after ]")
			}
			s = strings.TrimPrefix(s, ":")
			continue
		}
		i := strings.Index(s, ":")
		if i < 0 {
			parts = append(parts, s)
			break
		}
		parts = append(parts, s[:i])
		s = s[i+1:]
	}
	return parts, nil
}

func isPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 0 && n <= 65535
}

func joinAddr(host, port string) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + port
}

// parseForwardSpec fills Local and Remote from an ssh-style spec. For a
// local forward the listening side comes first (ssh -L order), for a
// reverse one the host side (ssh -R order).
func parseForwardSpec(req *core.ForwardRequest, spec string, reverse bool) error {
	parts, err := splitSpec(spec)
	if err != nil {
		return err
	}
	var listen, target string
	switch len(parts) {
	case 1: // port
		if reverse {
			listen, target = parts[0], parts[0]
		} else {
			target = parts[0]
		}
	case 2: // lport:rport, or host:port (target only, local forward)
		if !isPort(parts[0]) {
			if reverse {
				return fmt.Errorf("invalid spec %q: want port[:port]", spec)
			}
			target = joinAddr(parts[0], parts[1])
		} else {
			listen, target = parts[0], parts[1]
		}
	case 3: // lport:host:port
		listen, target = parts[0], joinAddr(parts[1], parts[2])
	case 4: // bind:lport:host:port
		listen, target = joinAddr(parts[0], parts[1]), joinAddr(parts[2], parts[3])
	default:
		return fmt.Errorf("invalid spec %q", spec)
	}
	for _, p := range parts {
		if p == "" {
			return fmt.Errorf("invalid spec %q: empty field", spec)
		}
	}
	req.Reverse = reverse
	if reverse {
		req.Remote, req.Local = listen, target
	} else {
		req.Local, req.Remote = listen, target
	}
	return nil
}
