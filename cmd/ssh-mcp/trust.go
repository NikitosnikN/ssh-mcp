package main

import (
	"context"
	"fmt"
	"os"

	"github.com/NikitosnikN/ssh-mcp/internal/client"
	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// trustHost implements `ssh-mcp trust <host>`: it records the host key of a
// configured host in its known_hosts file (the host's known_hosts setting,
// else ~/.ssh/known_hosts) and prints the fingerprint to stderr.
func trustHost(ctx context.Context, alias string) error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	h, ok := cfg.Hosts[alias]
	if !ok {
		return fmt.Errorf("unknown host %q (see `ssh-mcp hosts`)", alias)
	}
	t, err := sshpool.Resolve(alias, h)
	if err != nil {
		return err
	}
	fp, err := sshpool.Trust(ctx, t, h.KnownHosts)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "ssh-mcp: %s (%s) host key %s recorded in %s\n", alias, t.Addr, fp, trustPath(t, h))
	return nil
}

func trustPath(t *sshpool.Target, h config.Host) string {
	if h.KnownHosts != "" {
		return h.KnownHosts
	}
	return t.KnownHosts
}

func init() {
	// The CLI package leaves TrustFunc nil (tests); the binary wires it here.
	client.TrustFunc = trustHost
}
