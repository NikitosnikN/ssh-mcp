package client

import (
	"fmt"
	"strings"

	"github.com/urfave/cli/v3"
)

// envSource is a cli.ValueSource reading through the injected Getenv, so
// tests do not depend on the process environment. It reports itself as an
// env source, which makes help show `[$NAME]`.
type envSource struct {
	key string
	get func(string) string
}

func (e envSource) Lookup() (string, bool) {
	v := e.get(e.key)
	return v, v != ""
}
func (e envSource) String() string   { return fmt.Sprintf("environment variable %q", e.key) }
func (e envSource) GoString() string { return fmt.Sprintf("envSource{%q}", e.key) }
func (e envSource) IsFromEnv() bool  { return true }
func (e envSource) Key() string      { return e.key }

func (c *CLI) envChain(key string) cli.ValueSourceChain {
	return cli.NewValueSourceChain(envSource{key: key, get: c.getenv})
}

// globalFlags are accepted before the command name and, being persistent,
// after it as well.
func (c *CLI) globalFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "url", Usage: "server base URL", Value: DefaultURL, Sources: c.envChain("SSH_MCP_URL")},
		&cli.StringFlag{Name: "token", Usage: "bearer token (prefer the environment variable)", Sources: c.envChain("SSH_MCP_TOKEN")},
		&cli.StringFlag{Name: "session", Aliases: []string{"s"}, Usage: "session id", Sources: c.envChain("SSH_MCP_SESSION")},
		&cli.BoolFlag{Name: "json", Usage: "print the full JSON response"},
		&cli.BoolFlag{Name: "no-autostart", Usage: "do not start a local server when none is running (or SSH_MCP_NO_AUTOSTART=1)"},
		&cli.BoolFlag{Name: "version", Aliases: []string{"v"}, Usage: "print the version and exit", Local: true},
	}
}

// common holds the values of the global flags.
type common struct {
	url, token, session string
	noAutostart, json   bool
}

func (c *CLI) common(cmd *cli.Command) *common {
	o := &common{
		url:         cmd.String("url"),
		token:       cmd.String("token"),
		session:     cmd.String("session"),
		json:        cmd.Bool("json"),
		noAutostart: cmd.Bool("no-autostart"),
	}
	switch strings.ToLower(c.getenv("SSH_MCP_NO_AUTOSTART")) {
	case "1", "true", "yes", "on":
		o.noAutostart = true
	}
	return o
}

// Flag shorthands.

func strFlag(name, usage string, aliases ...string) *cli.StringFlag {
	return &cli.StringFlag{Name: name, Aliases: aliases, Usage: usage}
}

func boolFlag(name, usage string, aliases ...string) *cli.BoolFlag {
	return &cli.BoolFlag{Name: name, Aliases: aliases, Usage: usage}
}

func intFlag(name, usage string, aliases ...string) *cli.IntFlag {
	return &cli.IntFlag{Name: name, Aliases: aliases, Usage: usage, HideDefault: true}
}

func envFlag(usage string) *cli.StringSliceFlag {
	return &cli.StringSliceFlag{Name: "env", Usage: usage}
}
