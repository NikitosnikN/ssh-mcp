// Command ssh-mcp is both the server (`ssh-mcp serve`) and a thin CLI client
// of that server's REST API.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/urfave/cli/v3"

	"github.com/NikitosnikN/ssh-mcp/internal/client"
	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/engine"
	"github.com/NikitosnikN/ssh-mcp/internal/policy"
	"github.com/NikitosnikN/ssh-mcp/internal/server"
)

// version and commit are set at release build time:
// -ldflags "-X main.version=v1.0.0 -X main.commit=abc1234".
var (
	version = "dev"
	commit  = ""
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cli := newCLI(os.Stdin, os.Stdout, os.Stderr)
	code := cli.Run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func newCLI(stdin io.Reader, stdout, stderr io.Writer) *client.CLI {
	return &client.CLI{
		Stdin: stdin, Stdout: stdout, Stderr: stderr,
		Version: versionString(),
		Serve:   func(ctx context.Context, args []string) int { return serve(ctx, args, stderr) },
		Start:   autostart,
	}
}

// autostart launches a detached local server listening where baseURL points.
func autostart(ctx context.Context, baseURL string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args, err := client.ServeArgsFor(baseURL)
	if err != nil {
		return err
	}
	_, err = client.Detach(ctx, client.DetachOptions{Exe: exe, Args: args, URL: baseURL})
	return err
}

// serveFlags are the options of `ssh-mcp serve`.
type serveFlags struct {
	cfgPath, listen, cert, key string
	detach, structured         bool
}

// serve implements `ssh-mcp serve`; args are the arguments after "serve".
func serve(ctx context.Context, args []string, stderr io.Writer) int {
	var (
		f    serveFlags
		code = client.ExitOK
	)
	cmd := &cli.Command{
		Name:      "ssh-mcp serve",
		Usage:     "run the MCP + REST server",
		UsageText: "ssh-mcp serve [options]",
		Writer:    stderr,
		ErrWriter: stderr,
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "config", Usage: "config file (default $SSH_MCP_CONFIG or ~/.config/ssh-mcp/config.yaml)", Destination: &f.cfgPath},
			&cli.StringFlag{Name: "listen", Usage: "listen address (default http.listen, 127.0.0.1:7422)", Destination: &f.listen},
			&cli.StringFlag{Name: "tls-cert", Usage: "TLS certificate file", Destination: &f.cert},
			&cli.StringFlag{Name: "tls-key", Usage: "TLS key file", Destination: &f.key},
			&cli.BoolFlag{Name: "detach", Usage: "run in the background; logs go to ~/.local/state/ssh-mcp/server.log", Destination: &f.detach},
			&cli.BoolFlag{Name: "structured", Usage: "also send structuredContent in MCP tool results", Destination: &f.structured},
		},
		HideHelpCommand: true,
		ExitErrHandler:  func(context.Context, *cli.Command, error) {},
		OnUsageError: func(_ context.Context, _ *cli.Command, err error, _ bool) error {
			fmt.Fprintf(stderr, "ssh-mcp: %v\n", err)
			return cli.Exit("", client.ExitUsage)
		},
		Action: func(ctx context.Context, _ *cli.Command) error {
			code = runServe(ctx, args, f, stderr)
			return nil
		},
	}
	// A fresh context keeps urfave from attaching this command to the outer
	// `serve` command stored in ctx; cancellation is forwarded.
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()
	if err := cmd.Run(runCtx, append([]string{"ssh-mcp serve"}, args...)); err != nil {
		var ec cli.ExitCoder
		if errors.As(err, &ec) {
			return ec.ExitCode()
		}
		fmt.Fprintf(stderr, "ssh-mcp: %v\n", err)
		return client.ExitUsage
	}
	return code
}

func runServe(ctx context.Context, args []string, f serveFlags, stderr io.Writer) int {
	cfg, err := config.Load(f.cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: config: %v\n", err)
		return client.ExitUsage
	}
	if f.listen != "" {
		cfg.HTTP.Listen = f.listen
	}
	if f.cert != "" {
		cfg.HTTP.TLSCert = f.cert
	}
	if f.key != "" {
		cfg.HTTP.TLSKey = f.key
	}

	if f.detach {
		return detachServe(ctx, args, cfg, stderr)
	}

	checker, err := policy.New(cfg.Policy)
	if err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: policy: %v\n", err)
		return client.ExitUsage
	}
	eng, err := engine.New(cfg, engine.WithGuard(policyGuard{checker}))
	if err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: engine: %v\n", err)
		return client.ExitFail
	}
	defer eng.Close()
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	srv, err := server.New(cfg, eng, server.WithVersion(resolvedVersion()), server.WithStructured(f.structured), server.WithLogger(logger))
	if err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: %v\n", err)
		return client.ExitUsage
	}
	// Presets marked autostart connect in the background: an unreachable
	// host must not delay the server, its forwards keep retrying.
	go func() {
		for _, err := range eng.StartForwards(ctx) {
			logger.Warn("autostart forward", "err", err)
		}
	}()
	if err := srv.ListenAndServe(ctx); err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: serve: %v\n", err)
		return client.ExitFail
	}
	return client.ExitOK
}

// detachServe re-executes the binary without --detach in the background.
func detachServe(ctx context.Context, args []string, cfg *config.Config, stderr io.Writer) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: %v\n", err)
		return client.ExitFail
	}
	scheme := "http"
	if cfg.HTTP.TLSCert != "" {
		scheme = "https"
	}
	host, port, err := net.SplitHostPort(cfg.HTTP.Listen)
	if err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: invalid listen address %q\n", cfg.HTTP.Listen)
		return client.ExitUsage
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	url := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port))
	pid, err := client.Detach(ctx, client.DetachOptions{
		Exe:  exe,
		Args: append([]string{"serve"}, client.StripDetach(args)...),
		URL:  url,
	})
	if err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: %v\n", err)
		return client.ExitFail
	}
	fmt.Fprintf(stderr, "ssh-mcp: server started (pid %d, %s), log: %s/server.log\n", pid, url, client.StateDir())
	return client.ExitOK
}
