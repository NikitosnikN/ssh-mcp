package client

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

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
	// Start launches a detached local server for baseURL (autostart hook).
	// nil disables autostart.
	Start func(ctx context.Context, baseURL string) error
	// Serve implements `ssh-mcp serve` (kept in main: it needs the engine).
	Serve   func(ctx context.Context, args []string) int
	Version string
	HTTP    *http.Client // nil = http.DefaultClient
}

// common holds the options every client command shares.
type common struct {
	url         string
	noAutostart bool
	session     string
	json        bool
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

func (c *CLI) defaults() *common {
	o := &common{url: c.getenv("SSH_MCP_URL"), session: c.getenv("SSH_MCP_SESSION")}
	if o.url == "" {
		o.url = DefaultURL
	}
	switch strings.ToLower(c.getenv("SSH_MCP_NO_AUTOSTART")) {
	case "1", "true", "yes", "on":
		o.noAutostart = true
	}
	return o
}

// register adds the shared flags; current values of o act as defaults.
func (o *common) register(fs *flag.FlagSet) {
	fs.StringVar(&o.url, "url", o.url, "")
	fs.BoolVar(&o.noAutostart, "no-autostart", o.noAutostart, "")
	fs.StringVar(&o.session, "s", o.session, "")
	fs.StringVar(&o.session, "session", o.session, "")
	fs.BoolVar(&o.json, "json", o.json, "")
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// parseInterspersed parses flags that may appear before, between or after
// positional arguments (`run prod 'df -h' -p`). A lone "--" ends flag
// parsing; everything after it is positional.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if len(args) > 0 && args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		consumed := len(args) - fs.NArg()
		rest := fs.Args()
		if consumed > 0 && args[consumed-1] == "--" {
			// flag.Parse swallowed a terminator.
			return append(pos, rest...), nil
		}
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

type parsed struct {
	pos []string
	o   *common
}

// newFlagSet builds a silent flag set; errors are reported by parse.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parse runs parseInterspersed and reports usage problems. ok=false means
// the command is finished with the returned exit code.
func (c *CLI) parse(cmd string, fs *flag.FlagSet, args []string) (pos []string, code int, ok bool) {
	pos, err := parseInterspersed(fs, args)
	if err == nil {
		return pos, 0, true
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(c.Stdout, usageFor(cmd))
		return nil, ExitOK, false
	}
	return nil, c.usageErr(cmd, "%v", err), false
}

func (c *CLI) usageErr(cmd, format string, a ...any) int {
	fmt.Fprintf(c.Stderr, "ssh-mcp: %s\n%s\n", fmt.Sprintf(format, a...), usageFor(cmd))
	return ExitUsage
}

// Run executes one CLI invocation (args exclude the program name) and
// returns the process exit code.
func (c *CLI) Run(ctx context.Context, args []string) int {
	o := c.defaults()
	g := newFlagSet("ssh-mcp")
	o.register(g)
	// Leading global flags (ssh-mcp --url http://h:7422 run ...); the flag
	// package stops at the first non-flag, which is the command name.
	if err := g.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(c.Stdout, helpText())
			return ExitOK
		}
		fmt.Fprintf(c.Stderr, "ssh-mcp: %v\n%s\n", err, helpText())
		return ExitUsage
	}
	args = g.Args()
	if len(args) == 0 {
		fmt.Fprintln(c.Stderr, helpText())
		return ExitUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprintln(c.Stdout, helpText())
		return ExitOK
	case "version", "--version":
		fmt.Fprintln(c.Stdout, "ssh-mcp "+c.versionOrDev())
		return ExitOK
	case "serve":
		if c.Serve == nil {
			fmt.Fprintln(c.Stderr, "ssh-mcp: serve is not available in this build")
			return ExitFail
		}
		return c.Serve(ctx, rest)
	}
	handler, ok := c.commands()[cmd]
	if !ok {
		fmt.Fprintf(c.Stderr, "ssh-mcp: unknown command %q\n%s\n", cmd, helpText())
		return ExitUsage
	}
	return handler(ctx, o, rest)
}

func (c *CLI) versionOrDev() string {
	if c.Version == "" {
		return "dev"
	}
	return c.Version
}

type cmdFunc func(ctx context.Context, o *common, args []string) int

func (c *CLI) commands() map[string]cmdFunc {
	return map[string]cmdFunc{
		"run":      c.cmdRun,
		"out":      c.cmdOut,
		"job":      c.cmdJob,
		"jobs":     c.cmdJobs,
		"overview": c.cmdOverview,
		"sessions": c.cmdSessions,
		"session":  c.cmdSession,
		"hosts":    c.cmdHosts,
		"policy":   c.cmdPolicy,
		"fs":       c.cmdFS,
		"trust":    c.cmdTrust,
	}
}

// call performs a REST call, starting a local server once if needed.
func (c *CLI) call(ctx context.Context, o *common, endpoint string, req any) (*core.Response, error) {
	cl := &Client{BaseURL: o.url, Token: c.getenv("SSH_MCP_TOKEN"), HTTP: c.HTTP}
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

// finish prints a response and maps it to an exit code.
func (c *CLI) finish(o *common, resp *core.Response, err error) int {
	if err != nil {
		return c.fail(err)
	}
	c.printResponse(o, resp)
	if resp.IsError {
		return ExitFail
	}
	return ExitOK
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

// fail reports an error: server answers are exit 1, everything else 2.
func (c *CLI) fail(err error) int {
	var ae *APIError
	if errors.As(err, &ae) {
		fmt.Fprintf(c.Stderr, "ssh-mcp: %v\n", ae)
		return ExitFail
	}
	fmt.Fprintf(c.Stderr, "ssh-mcp: %v\n", err)
	return ExitUsage
}
