package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Exit codes.
const (
	ExitOK    = 0
	ExitFail  = 1 // the command failed (Response.IsError, API error)
	ExitUsage = 2 // usage or transport error
)

// TrustFunc is wired to sshpool later: it records the host key of a host
// (TOFU, operator-initiated). Until then `ssh-mcp trust` reports
// "not implemented".
var TrustFunc func(ctx context.Context, host string) error

// CLI runs ssh-mcp commands. All I/O and environment access is injected so
// commands are testable.
type CLI struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
	// IsTerminal reports whether Stdin is interactive (default: a char device).
	IsTerminal func() bool
	// ReadPassword reads a secret without echo when IsTerminal is true
	// (default: term.ReadPassword on Stdin).
	ReadPassword func() (string, error)
	// Start launches a detached local server for baseURL (autostart hook).
	// nil disables autostart.
	Start func(ctx context.Context, baseURL string) error
	// Serve implements `ssh-mcp serve` (kept in main: it needs the engine).
	// It receives the raw arguments after "serve".
	Serve   func(ctx context.Context, args []string) int
	Version string
	HTTP    *http.Client // nil = http.DefaultClient
}

func (c *CLI) getenv(k string) string {
	if c.Getenv == nil {
		return os.Getenv(k)
	}
	return c.Getenv(k)
}

func (c *CLI) terminal() bool {
	if c.IsTerminal != nil {
		return c.IsTerminal()
	}
	f, ok := c.Stdin.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func (c *CLI) versionOrDev() string {
	if c.Version == "" {
		return "dev"
	}
	return c.Version
}

// Run executes one CLI invocation (args exclude the program name) and
// returns the process exit code.
func (c *CLI) Run(ctx context.Context, args []string) int {
	err := c.root().Run(ctx, append([]string{"ssh-mcp"}, args...))
	return c.exitCode(err)
}

// exitCode reports err on stderr and maps it to an exit code. Errors that
// are not cli.ExitCoders (flag parsing, bad flag values) are usage errors.
func (c *CLI) exitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var ec cli.ExitCoder
	if errors.As(err, &ec) {
		if msg := ec.Error(); msg != "" {
			fmt.Fprintf(c.Stderr, "ssh-mcp: %s\n", msg)
		}
		return ec.ExitCode()
	}
	fmt.Fprintf(c.Stderr, "ssh-mcp: %v\n", err)
	return ExitUsage
}

// root builds the command tree. It is rebuilt on every Run because flag
// values are stored in the flags themselves.
func (c *CLI) root() *cli.Command {
	return &cli.Command{
		Name:                      "ssh-mcp",
		Usage:                     "long-lived SSH sessions for AI agents (MCP server + CLI client)",
		UsageText:                 "ssh-mcp [global options] <command> [args]",
		Description:               "Flags may appear before or after the command's arguments.\nExit codes: 0 ok, 1 command failed, 2 usage/transport error.",
		Reader:                    c.Stdin,
		Writer:                    c.Stdout,
		ErrWriter:                 c.Stderr,
		Flags:                     c.globalFlags(),
		Commands:                  c.commands(),
		DisableSliceFlagSeparator: true,
		// Run maps errors to exit codes itself; never os.Exit from the library.
		ExitErrHandler: func(context.Context, *cli.Command, error) {},
		OnUsageError:   c.onUsageError,
		Action:         c.rootAction,
	}
}

// rootAction runs when no command matched.
func (c *CLI) rootAction(_ context.Context, cmd *cli.Command) error {
	if cmd.Bool("version") {
		fmt.Fprintln(c.Stdout, "ssh-mcp "+c.versionOrDev())
		return nil
	}
	if cmd.NArg() == 0 {
		cli.HelpPrinter(c.Stderr, cli.RootCommandHelpTemplate, cmd.Root())
		return cli.Exit("", ExitUsage)
	}
	return cli.Exit(fmt.Sprintf("unknown command %q (see 'ssh-mcp help')", cmd.Args().First()), ExitUsage)
}

func (c *CLI) commands() []*cli.Command {
	return []*cli.Command{
		c.serveCmd(),
		c.runCmd(),
		c.outCmd(),
		c.jobCmd(),
		c.jobsCmd(),
		c.overviewCmd(),
		c.sessionsCmd(),
		c.sessionCmd(),
		c.hostsCmd(),
		c.hostCmd(),
		c.policyCmd(),
		c.fsCmd(),
		c.cpCmd(),
		c.forwardCmd(),
		c.waitCmd(),
		c.logsCmd(),
		c.trustCmd(),
		c.versionCmd(),
	}
}

func (c *CLI) serveCmd() *cli.Command {
	return &cli.Command{
		Name:  "serve",
		Usage: "run the MCP + REST server",
		UsageText: "ssh-mcp serve [--config f] [--listen addr] [--tls-cert f --tls-key f]\n" +
			"                [--detach] [--structured]",
		// serve parses its own flags (see cmd/ssh-mcp).
		SkipFlagParsing: true,
		Action: func(ctx context.Context, cmd *cli.Command) error {
			if c.Serve == nil {
				return cli.Exit("serve is not available in this build", ExitFail)
			}
			if code := c.Serve(ctx, cmd.Args().Slice()); code != ExitOK {
				return cli.Exit("", code)
			}
			return nil
		},
	}
}

func (c *CLI) versionCmd() *cli.Command {
	return &cli.Command{
		Name:  "version",
		Usage: "print the version",
		Action: func(context.Context, *cli.Command) error {
			fmt.Fprintln(c.Stdout, "ssh-mcp "+c.versionOrDev())
			return nil
		},
	}
}

// newCmd builds a client command whose action receives the global options.
func (c *CLI) newCmd(name, usage, argsUsage string, flags []cli.Flag,
	run func(ctx context.Context, cmd *cli.Command, o *common) error) *cli.Command {
	return &cli.Command{
		Name: name, Usage: usage, ArgsUsage: argsUsage, Flags: flags,
		DisableSliceFlagSeparator: true,
		// A positional named "help" must stay an argument, not a subcommand.
		HideHelpCommand: true,
		OnUsageError:    c.onUsageError,
		Action: func(ctx context.Context, cmd *cli.Command) error {
			return run(ctx, cmd, c.common(cmd))
		},
	}
}

func (c *CLI) onUsageError(_ context.Context, cmd *cli.Command, err error, _ bool) error {
	return cli.Exit(fmt.Sprintf("%v\nsee '%s --help'", err, cmd.FullName()), ExitUsage)
}

// usageErr is a usage error that also shows how to call the command.
func usageErr(cmd *cli.Command, format string, a ...any) error {
	usage := cmd.UsageText
	if usage == "" {
		usage = strings.TrimSpace(cmd.FullName() + " " + cmd.ArgsUsage)
	}
	return cli.Exit(fmt.Sprintf(format, a...)+"\nusage: "+usage, ExitUsage)
}

// call performs a REST call, starting a local server once if needed.
func (c *CLI) call(ctx context.Context, o *common, endpoint string, req any) (*core.Response, error) {
	token := o.token
	cl := &Client{BaseURL: o.url, Token: token, HTTP: c.HTTP}
	resp, err := cl.Call(ctx, endpoint, req)
	if err != nil && c.Start != nil && ShouldAutostart(o.url, o.noAutostart, err) {
		fmt.Fprintln(c.Stderr, "ssh-mcp: server not running, starting it...")
		if serr := c.Start(ctx, o.url); serr != nil {
			return nil, &TransportError{fmt.Errorf("autostart failed: %w (original: %v)", serr, err)}
		}
		return cl.Call(ctx, endpoint, req)
	}
	return resp, err
}

// finish prints a response and maps it to an exit error.
func (c *CLI) finish(o *common, resp *core.Response, err error) error {
	if err != nil {
		return fail(err)
	}
	c.printResponse(o, resp)
	if resp.IsError || resp.Failed {
		return cli.Exit("", ExitFail)
	}
	return nil
}

func (c *CLI) printResponse(o *common, resp *core.Response) {
	if o.json {
		b, err := json.Marshal(resp)
		if err != nil {
			fmt.Fprintf(c.Stderr, "ssh-mcp: %v\n", err)
			return
		}
		fmt.Fprintln(c.Stdout, string(b))
		return
	}
	if resp.Text == "" {
		return
	}
	fmt.Fprint(c.Stdout, resp.Text)
	if !strings.HasSuffix(resp.Text, "\n") {
		fmt.Fprintln(c.Stdout)
	}
}

// fail maps an error: server answers are exit 1, everything else 2.
func fail(err error) error {
	var ae *APIError
	if errors.As(err, &ae) {
		return cli.Exit(ae.Error(), ExitFail)
	}
	return cli.Exit(err.Error(), ExitUsage)
}
