package policy

import (
	"fmt"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
)

// extraRule converts a config extra_allow entry into a Rule. Require lists
// flags that must all be present, Sub the allowed first non-flag argument,
// Deny forbidden arguments (prefix match).
func extraRule(ar config.AllowRule) (string, *Rule, error) {
	name := strings.TrimSpace(ar.Cmd)
	if name == "" {
		return "", nil, fmt.Errorf("empty cmd")
	}
	if strings.ContainsAny(name, " \t\n") {
		return "", nil, fmt.Errorf("cmd %q must be a single command name", name)
	}
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	r := &Rule{
		Names:      []string{name},
		Category:   "extra",
		Require:    ar.Require,
		Sub:        ar.Sub,
		DenyPrefix: ar.Deny,
		DynOK:      len(ar.Deny) == 0 && len(ar.Require) == 0,
	}
	return name, r, nil
}
