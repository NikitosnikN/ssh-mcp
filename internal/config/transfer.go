package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Transfer limits file copies between the ssh-mcp machine and hosts (the cp
// tool). The limits apply to MCP clients and to token holders; the local
// CLI operator is not restricted.
type Transfer struct {
	// LocalRoots are the local directories copies may read and write
	// (default: the home directory and the system temp directory).
	LocalRoots []string `yaml:"local_roots"`
	// DenyLocal adds local path globs that are never read or written, on top
	// of the built-in list (SSH keys, ssh-mcp's own config and state, shell
	// startup files, cloud credentials).
	DenyLocal []string `yaml:"deny_local"`
	// MaxFiles bounds the entries of one recursive copy (default 10000).
	MaxFiles int `yaml:"max_files"`
}

func (t *Transfer) expand() {
	for i, p := range t.LocalRoots {
		t.LocalRoots[i] = ExpandHome(p)
	}
}

// ForwardPreset is a named port forward from the config.
type ForwardPreset struct {
	Host string `yaml:"host"`
	// Remote is the address on the host: the target of a local forward, the
	// listening address of a reverse one ("5432" = localhost:5432).
	Remote string `yaml:"remote"`
	// Local is the address on the ssh-mcp machine: the listening address of
	// a local forward (default: the remote port on 127.0.0.1), the target of
	// a reverse one.
	Local string `yaml:"local"`
	// Reverse makes it a remote (ssh -R) forward.
	Reverse bool `yaml:"reverse"`
	// Autostart opens the forward when the server starts.
	Autostart bool `yaml:"autostart"`
}

func (c *Config) validateForwards() error {
	for name, f := range c.Forwards {
		if strings.TrimSpace(f.Host) == "" {
			return fmt.Errorf("forwards.%s.host: required", name)
		}
		if f.Remote == "" {
			return fmt.Errorf("forwards.%s.remote: required", name)
		}
		if _, err := ParseAddr(f.Remote, "localhost"); err != nil {
			return fmt.Errorf("forwards.%s.remote: %w", name, err)
		}
		if f.Local == "" && f.Reverse {
			return fmt.Errorf("forwards.%s.local: required for a reverse forward", name)
		}
		if f.Local != "" {
			if _, err := ParseAddr(f.Local, "127.0.0.1"); err != nil {
				return fmt.Errorf("forwards.%s.local: %w", name, err)
			}
		}
	}
	return nil
}

// ParseAddr normalizes "port", ":port", "host:port" or "[v6]:port" to
// host:port, using defHost when the host is missing.
func ParseAddr(s, defHost string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty address")
	}
	host, port := defHost, s
	if strings.Contains(s, ":") {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return "", fmt.Errorf("invalid address %q (want port or host:port)", s)
		}
		host, port = h, p
		if host == "" {
			host = defHost
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return "", fmt.Errorf("invalid port in %q", s)
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), nil
}
