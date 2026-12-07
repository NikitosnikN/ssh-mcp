package engine

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/secret"
)

// parseAddress splits "[user@]host[:port]"; IPv6 literals need [brackets]
// when a port follows. A bare IPv6 literal (several colons) has no port.
func parseAddress(s string) (user, host string, port int, err error) {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "@"); i >= 0 {
		user, s = s[:i], s[i+1:]
		if user == "" {
			return "", "", 0, fmt.Errorf("address %q: empty user", s)
		}
	}
	portStr := ""
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return "", "", 0, fmt.Errorf("address %q: missing ]", s)
		}
		host, s = s[1:end], s[end+1:]
		if s != "" {
			if !strings.HasPrefix(s, ":") {
				return "", "", 0, fmt.Errorf("address %q: unexpected text after ]", s)
			}
			portStr = s[1:]
		}
	case strings.Count(s, ":") == 1:
		host, portStr, _ = strings.Cut(s, ":")
	default:
		host = s
	}
	if host == "" {
		return "", "", 0, fmt.Errorf("address: empty host")
	}
	if portStr != "" {
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", "", 0, fmt.Errorf("address: invalid port %q", portStr)
		}
		port = p
	}
	return user, host, port, nil
}

// capMode lowers mode to limit when it ranks higher; "" stays "".
func capMode(mode, limit string) string {
	if mode != "" && limit != "" && rank(mode) > rank(limit) {
		return limit
	}
	return mode
}

// authSummary names the credentials a host is configured with.
func authSummary(h config.Host) string {
	var parts []string
	if h.Identity != "" {
		parts = append(parts, "key")
	}
	if h.Password != "" {
		parts = append(parts, "password")
	}
	if len(parts) == 0 {
		return "default"
	}
	return strings.Join(parts, "+")
}

// tildePath shortens the home directory prefix of p.
func tildePath(p string) string {
	if home, err := os.UserHomeDir(); err == nil && home != "" && strings.HasPrefix(p, home+string(os.PathSeparator)) {
		return "~" + p[len(home):]
	}
	return p
}

// secretTx stores keyring secrets and can undo what it did.
type secretTx struct {
	alias string
	undo  []func()
}

// store saves value under kind and returns the "keyring" reference. Any
// previous keyring value is remembered so rollback can restore it.
func (t *secretTx) store(kind, value string) (string, error) {
	old, oerr := secret.Resolve(secret.RefKeyring, t.alias, kind)
	ref, err := secret.Store(t.alias, kind, value)
	if err != nil {
		return "", err
	}
	t.undo = append(t.undo, func() {
		if oerr == nil {
			_, _ = secret.Store(t.alias, kind, old)
			return
		}
		_ = secret.Delete(t.alias, kind)
	})
	return ref, nil
}

func (t *secretTx) rollback() {
	for i := len(t.undo) - 1; i >= 0; i-- {
		t.undo[i]()
	}
	t.undo = nil
}

// deleteKeyringSecrets removes the keyring secrets h refers to and returns
// the first error.
func deleteKeyringSecrets(alias string, h config.Host) error {
	var first error
	for _, s := range []struct{ ref, kind string }{
		{h.Password, secret.KindPassword}, {h.Passphrase, secret.KindPassphrase},
	} {
		if s.ref != secret.RefKeyring {
			continue
		}
		if err := secret.Delete(alias, s.kind); err != nil && first == nil {
			first = err
		}
	}
	return first
}
