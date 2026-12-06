// Command ssh-mcp is both the server (`ssh-mcp serve`) and a thin CLI client
// of that server's REST API.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/NikitosnikN/ssh-mcp/internal/client"
	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/engine"
	"github.com/NikitosnikN/ssh-mcp/internal/server"
)

// version is overridden at build time: -ldflags "-X main.version=v0.1.0".
var version = "dev"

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
		Version: version,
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

// serve implements `ssh-mcp serve`.
func serve(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: ssh-mcp serve [--config path] [--listen addr] [--tls-cert f --tls-key f] [--detach] [--structured]")
	}
	var (
		cfgPath, listen, cert, key string
		detach, structured         bool
	)
	fs.StringVar(&cfgPath, "config", "", "config file (default $SSH_MCP_CONFIG or ~/.config/ssh-mcp/config.yaml)")
	fs.StringVar(&listen, "listen", "", "listen address (default http.listen, 127.0.0.1:7422)")
	fs.StringVar(&cert, "tls-cert", "", "TLS certificate file")
	fs.StringVar(&key, "tls-key", "", "TLS key file")
	fs.BoolVar(&detach, "detach", false, "run in the background; logs go to ~/.local/state/ssh-mcp/server.log")
	fs.BoolVar(&structured, "structured", false, "also send structuredContent in MCP tool results")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return client.ExitOK
		}
		return client.ExitUsage
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: config: %v\n", err)
		return client.ExitUsage
	}
	if listen != "" {
		cfg.HTTP.Listen = listen
	}
	if cert != "" {
		cfg.HTTP.TLSCert = cert
	}
	if key != "" {
		cfg.HTTP.TLSKey = key
	}

	if detach {
		return detachServe(ctx, args, cfg, stderr)
	}

	eng, err := engine.New(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: engine: %v\n", err)
		return client.ExitFail
	}
	defer eng.Close()
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	srv, err := server.New(cfg, eng, server.WithVersion(version), server.WithStructured(structured), server.WithLogger(logger))
	if err != nil {
		fmt.Fprintf(stderr, "ssh-mcp: %v\n", err)
		return client.ExitUsage
	}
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
