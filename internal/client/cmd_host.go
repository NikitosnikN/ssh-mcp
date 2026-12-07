package client

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// hostCmd: ssh-mcp host add|rm|list. Secret values typed here travel to the
// server in the request body (loopback by default, TLS otherwise) and are
// stored in the server's OS keyring; the config only gets the reference.
func (c *CLI) hostCmd() *cli.Command {
	cmd := c.newCmd("host", "add, remove or list hosts", "add|rm|list ...", []cli.Flag{
		strFlag("user", "SSH user (overrides user@ in the address)"),
		intFlag("port", "SSH port (overrides :port in the address)"),
		strFlag("identity", "private key path on the server machine"),
		boolFlag("password", "prompt for the password and store it in the server keyring"),
		strFlag("password-ref", "password reference: env:NAME | file:/path | keyring"),
		boolFlag("passphrase", "prompt for the key passphrase and store it in the server keyring"),
		strFlag("passphrase-ref", "passphrase reference: env:NAME | file:/path | keyring"),
		strFlag("proxy-jump", "jump host(s), e.g. bastion or u@b:22"),
		strFlag("ssh-config", "Host alias in ~/.ssh/config to take settings from"),
		strFlag("known-hosts", "known_hosts file"),
		strFlag("mode", "starting mode: readonly | standard | full"),
		strFlag("max-mode", "mode ceiling: readonly | standard | full"),
		boolFlag("trust", "record the host key now (TOFU)"),
		boolFlag("replace", "overwrite an existing alias"),
		boolFlag("temporary", "do not save to (or delete from) the config file"),
		boolFlag("keep-secrets", "rm: keep the keyring secrets of the host"),
	}, nil)
	cmd.UsageText = "ssh-mcp host add <alias> [user@]addr[:port] [--user u] [--port n] [--identity key]\n" +
		"                    [--password | --password-ref ref] [--passphrase | --passphrase-ref ref]\n" +
		"                    [--proxy-jump h] [--ssh-config a] [--known-hosts f] [--mode m] [--max-mode m]\n" +
		"                    [--trust] [--replace] [--temporary]\n" +
		"ssh-mcp host rm <alias> [--keep-secrets] [--temporary]\n" +
		"ssh-mcp host list"
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		o := c.common(cmd)
		pos := cmd.Args().Slice()
		if len(pos) == 0 {
			return usageErr(cmd, "want add|rm|list")
		}
		switch action, rest := pos[0], pos[1:]; action {
		case "add":
			return c.hostAdd(ctx, cmd, o, rest)
		case "rm":
			if len(rest) != 1 {
				return usageErr(cmd, "rm wants exactly one <alias>")
			}
			resp, err := c.call(ctx, o, "host", core.HostRequest{
				Action: core.HostRm, Alias: rest[0],
				KeepSecrets: cmd.Bool("keep-secrets"), Temporary: cmd.Bool("temporary"),
			})
			return c.finish(o, resp, err)
		case "list":
			if len(rest) != 0 {
				return usageErr(cmd, "list takes no arguments")
			}
			resp, err := c.call(ctx, o, "session", core.SessionRequest{Action: "hosts"})
			return c.finish(o, resp, err)
		default:
			return usageErr(cmd, "unknown action %q", action)
		}
	}
	return cmd
}

func (c *CLI) hostAdd(ctx context.Context, cmd *cli.Command, o *common, rest []string) error {
	if len(rest) < 1 || len(rest) > 2 {
		return usageErr(cmd, "add wants <alias> [user@]addr[:port]")
	}
	for _, kind := range []string{"password", "passphrase"} {
		if cmd.Bool(kind) && cmd.String(kind+"-ref") != "" {
			return usageErr(cmd, "--%s and --%s-ref are mutually exclusive", kind, kind)
		}
	}
	req := core.HostRequest{
		Action: core.HostAdd, Alias: rest[0],
		User: cmd.String("user"), Port: cmd.Int("port"), Identity: cmd.String("identity"),
		Password: cmd.String("password-ref"), Passphrase: cmd.String("passphrase-ref"),
		ProxyJump: cmd.String("proxy-jump"), SSHConfig: cmd.String("ssh-config"),
		KnownHosts: cmd.String("known-hosts"), Mode: cmd.String("mode"), MaxMode: cmd.String("max-mode"),
		Trust: cmd.Bool("trust"), Replace: cmd.Bool("replace"), Temporary: cmd.Bool("temporary"),
	}
	if len(rest) == 2 {
		req.Address = rest[1]
	}
	if req.Address == "" && req.SSHConfig == "" {
		return usageErr(cmd, "add needs an address or --ssh-config")
	}
	who := promptLabel(req)
	var err error
	if cmd.Bool("password") {
		if req.PasswordValue, err = c.promptSecret("password for " + who + ": "); err != nil {
			return fail(err)
		}
	}
	if cmd.Bool("passphrase") {
		if req.PassphraseValue, err = c.promptSecret("passphrase for " + who + ": "); err != nil {
			return fail(err)
		}
	}
	resp, err := c.call(ctx, o, "host", req)
	return c.finish(o, resp, err)
}

// promptLabel is "user@host" for the secret prompts.
func promptLabel(r core.HostRequest) string {
	addr := r.Address
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		if r.User == "" {
			r.User = addr[:i]
		}
		addr = addr[i+1:]
	}
	if addr == "" {
		addr = r.Alias
	}
	if r.User != "" {
		return r.User + "@" + addr
	}
	return addr
}

// promptSecret reads one secret. On a terminal it prompts on stderr and does
// not echo; otherwise it consumes one line of stdin.
func (c *CLI) promptSecret(prompt string) (string, error) {
	if !c.terminal() {
		v, err := readLine(c.Stdin)
		if err != nil {
			return "", fmt.Errorf("read secret from stdin: %w", err)
		}
		return v, nil
	}
	fmt.Fprint(c.Stderr, prompt)
	read := c.ReadPassword
	if read == nil {
		f, ok := c.Stdin.(*os.File)
		if !ok {
			return readLine(c.Stdin)
		}
		read = func() (string, error) {
			b, err := term.ReadPassword(int(f.Fd()))
			return string(b), err
		}
	}
	v, err := read()
	fmt.Fprintln(c.Stderr)
	if err != nil {
		return "", fmt.Errorf("read secret: %w", err)
	}
	return v, nil
}

// readLine reads up to the next newline one byte at a time, so consecutive
// secrets can be piped on separate lines without over-reading.
func readLine(r io.Reader) (string, error) {
	var sb strings.Builder
	buf := make([]byte, 1)
	for {
		n, err := r.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			sb.WriteByte(buf[0])
		}
		if err != nil {
			if err == io.EOF && sb.Len() > 0 {
				break
			}
			return "", err
		}
	}
	return strings.TrimRight(sb.String(), "\r"), nil
}
