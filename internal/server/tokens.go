package server

import (
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Token is one entry of the bearer tokens file.
//
//   - {token: "...", namespace: "agent1", hosts: [prod], max_mode: readonly}
type Token struct {
	Token     string   `yaml:"token"`
	Namespace string   `yaml:"namespace"`
	Hosts     []string `yaml:"hosts"`
	MaxMode   string   `yaml:"max_mode"`
}

// Caller returns the core.Caller identity for this token.
func (t Token) Caller(client string) core.Caller {
	return core.Caller{Namespace: t.Namespace, Client: client, MaxMode: t.MaxMode, Hosts: t.Hosts}
}

// LoadTokens parses a tokens file. An empty file is an error: a configured
// tokens file must never silently disable authentication.
func LoadTokens(path string) ([]Token, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tokens file: %w", err)
	}
	var toks []Token
	if err := yaml.Unmarshal(data, &toks); err != nil {
		return nil, fmt.Errorf("parse tokens file %s: %w", path, err)
	}
	if len(toks) == 0 {
		return nil, fmt.Errorf("tokens file %s has no tokens", path)
	}
	seen := map[string]bool{}
	for i, t := range toks {
		if t.Token == "" {
			return nil, fmt.Errorf("tokens file %s: entry %d has an empty token", path, i+1)
		}
		if seen[t.Token] {
			return nil, fmt.Errorf("tokens file %s: duplicate token in entry %d", path, i+1)
		}
		seen[t.Token] = true
		switch t.MaxMode {
		case "", core.ModeStandard, core.ModeReadonly, core.ModeFull:
		default:
			return nil, fmt.Errorf("tokens file %s: entry %d: invalid max_mode %q", path, i+1, t.MaxMode)
		}
	}
	return toks, nil
}

// lookup finds the token matching a bearer value. It compares against every
// entry so timing does not reveal which entry matched.
func lookup(toks []Token, presented string) (idx int, ok bool) {
	idx = -1
	for i, t := range toks {
		if subtle.ConstantTimeCompare([]byte(t.Token), []byte(presented)) == 1 {
			idx = i
		}
	}
	return idx, idx >= 0
}

// bearer extracts the token from an Authorization header.
func bearer(r *http.Request) (string, bool) {
	f := strings.Fields(r.Header.Get("Authorization"))
	if len(f) != 2 || !strings.EqualFold(f[0], "bearer") {
		return "", false
	}
	return f[1], true
}

// IsLoopbackAddr reports whether a listen address binds only to loopback.
// An empty host (":7422") or an unspecified IP binds all interfaces.
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
