package client

import (
	"context"
	"errors"
	"fmt"

	"github.com/urfave/cli/v3"
)

// ErrNotImplemented may be returned by TrustFunc implementations.
var ErrNotImplemented = errors.New("not implemented")

// trustCmd: ssh-mcp trust <host> (operator-only TOFU of the host key).
func (c *CLI) trustCmd() *cli.Command {
	return c.newCmd("trust", "record the SSH host key of a host (TOFU)", "<host>", nil,
		func(ctx context.Context, cmd *cli.Command, _ *common) error {
			if cmd.NArg() != 1 {
				return usageErr(cmd, "want exactly one <host>")
			}
			host := cmd.Args().First()
			if TrustFunc == nil {
				return cli.Exit("trust: not implemented", ExitFail)
			}
			if err := TrustFunc(ctx, host); err != nil {
				if errors.Is(err, ErrNotImplemented) {
					return cli.Exit("trust: not implemented", ExitFail)
				}
				return cli.Exit(fmt.Sprintf("trust %s: %v", host, err), ExitFail)
			}
			fmt.Fprintf(c.Stdout, "trusted %s\n", host)
			return nil
		})
}
