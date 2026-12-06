// Package policy decides whether a shell command may run in a session.
//
// It is pure: no I/O, no SSH. Modes:
//
//   - full: everything is allowed (the command must still parse).
//   - standard: everything is allowed except sensitive paths (deny_paths).
//   - readonly: the command is parsed into an AST and only allowlisted
//     read-only commands with per-argument rules are accepted.
package policy

import (
	"fmt"
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Verdict is the outcome class of a check.
type Verdict int

const (
	Allow Verdict = iota
	Deny
	Confirm
)

func (v Verdict) String() string {
	switch v {
	case Allow:
		return "allow"
	case Deny:
		return "deny"
	case Confirm:
		return "confirm"
	}
	return "unknown"
}

// Options selects how a command is judged.
type Options struct {
	Mode    string // core.ModeStandard (default) | core.ModeReadonly | core.ModeFull
	Sandbox bool   // a read-only bwrap sandbox is active; file-write checks are relaxed in readonly
}

// Decision is the result of a check.
type Decision struct {
	Verdict    Verdict
	Reason     string // compact, e.g. "sed -i writes files"
	Suggestion string // e.g. "use sed without -i"
	// Cmd is the command to run when Verdict is Allow (sudo gets -n added),
	// or the offending command name on Deny/Confirm.
	Cmd  string
	Rule string // matched rule id, e.g. "readonly:sed:deny-flag:-i"
}

// String renders the decision the way it is shown to the agent.
func (d Decision) String() string {
	switch d.Verdict {
	case Allow:
		return "allow"
	case Confirm:
		return "confirm: " + d.Reason
	}
	if d.Suggestion == "" {
		return "denied: " + d.Reason
	}
	return "denied: " + d.Reason + "; " + d.Suggestion
}

// Checker judges commands. It is immutable after New and safe for
// concurrent use.
type Checker struct {
	rules      map[string]*Rule // builtin allowlist by command name
	extra      map[string]*Rule // config extra_allow, overrides builtin
	extraOrder []string
	paths      *pathMatcher
}

// New builds a Checker from the user policy: the builtin allowlist,
// extra_allow rules and deny_paths (added to the builtin sensitive paths).
func New(p config.Policy) (*Checker, error) {
	c := &Checker{rules: map[string]*Rule{}, extra: map[string]*Rule{}}
	for _, cat := range registry() {
		for i := range cat {
			r := &cat[i]
			for _, n := range r.Names {
				if _, dup := c.rules[n]; !dup {
					c.rules[n] = r
				}
			}
		}
	}
	for i, ar := range p.ExtraAllow {
		name, r, err := extraRule(ar)
		if err != nil {
			return nil, fmt.Errorf("policy.extra_allow[%d]: %w", i, err)
		}
		c.extra[name] = r
		c.extraOrder = append(c.extraOrder, name)
	}
	pm, err := newPathMatcher(p.DenyPaths)
	if err != nil {
		return nil, err
	}
	c.paths = pm
	return c, nil
}

func normMode(m string) string {
	switch m {
	case "", core.ModeStandard:
		return core.ModeStandard
	case core.ModeFull:
		return core.ModeFull
	}
	return core.ModeReadonly // unknown modes fail closed
}

func parse(cmd string) (*syntax.File, error) {
	return syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
}

// Check judges one shell command.
func (c *Checker) Check(cmd string, o Options) Decision {
	mode := normMode(o.Mode)
	f, err := parse(cmd)
	if err != nil {
		switch mode {
		case core.ModeStandard:
			// The remote shell reports the syntax error itself.
			return Decision{Verdict: Allow, Cmd: cmd, Rule: "standard"}
		}
		return Decision{Verdict: Deny, Cmd: cmd, Rule: mode + ":parse",
			Reason: "command cannot be parsed as bash: " + err.Error(), Suggestion: "fix the syntax"}
	}
	if mode == core.ModeFull {
		return Decision{Verdict: Allow, Cmd: cmd, Rule: "full"}
	}
	out := cmd
	if mode == core.ModeReadonly {
		w := &walker{c: c, sandbox: o.Sandbox}
		w.stmts(f.Stmts)
		if w.v != nil {
			id := "readonly:" + w.v.Rule
			if w.v.Cmd != "" && w.v.Cmd != "&" {
				id = "readonly:" + w.v.Cmd + ":" + w.v.Rule
			}
			return Decision{Verdict: Deny, Cmd: w.v.Cmd, Rule: id,
				Reason: w.v.Reason, Suggestion: w.v.Suggestion}
		}
		out = applyInserts(cmd, w.ins)
	}
	if d, bad := c.scanPaths(f, mode); bad {
		return d
	}
	if mode == core.ModeStandard {
		if d, hit := denylistCheck(f); hit {
			return d
		}
	}
	return Decision{Verdict: Allow, Cmd: out, Rule: mode}
}

// CheckBatch judges every command.
func (c *Checker) CheckBatch(cmds []string, o Options) []Decision {
	out := make([]Decision, len(cmds))
	for i, cmd := range cmds {
		out[i] = c.Check(cmd, o)
	}
	return out
}

// CheckPath judges a filesystem access done by a tool (SFTP) rather than a
// shell command. Writes are refused in readonly, even with a sandbox,
// because SFTP does not run inside it.
func (c *Checker) CheckPath(path string, write bool, o Options) Decision {
	mode := normMode(o.Mode)
	if mode == core.ModeFull {
		return Decision{Verdict: Allow, Cmd: path, Rule: "full"}
	}
	if mode == core.ModeReadonly && write {
		return Decision{Verdict: Deny, Cmd: path, Rule: "readonly:fs-write",
			Reason: "writing files is not allowed in readonly mode", Suggestion: "use mode standard"}
	}
	if pat, bad := c.paths.match(path); bad {
		return sensitiveDecision(mode, path, pat)
	}
	return Decision{Verdict: Allow, Cmd: path, Rule: mode}
}

func sensitiveDecision(mode, path, pat string) Decision {
	return Decision{Verdict: Deny, Cmd: path, Rule: mode + ":sensitive-path",
		Reason:     fmt.Sprintf("%s is a sensitive path (%s)", path, pat),
		Suggestion: "adjust policy.deny_paths if this access is intended"}
}

// scanPaths denies commands that mention a sensitive path in any word.
func (c *Checker) scanPaths(f *syntax.File, mode string) (Decision, bool) {
	var d Decision
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if found {
			return false
		}
		w, ok := n.(*syntax.Word)
		if !ok {
			return true
		}
		s, _ := wordString(w)
		for _, p := range argPaths(s) {
			if pat, bad := c.paths.match(p); bad {
				d, found = sensitiveDecision(mode, p, pat), true
				return false
			}
		}
		return true
	})
	return d, found
}

// Categories lists the category names understood by Show.
func (c *Checker) Categories() []string {
	seen := map[string]bool{}
	var cats []string
	for _, r := range c.rules {
		if !seen[r.Category] {
			seen[r.Category] = true
			cats = append(cats, r.Category)
		}
	}
	sort.Strings(cats)
	if len(c.extra) > 0 {
		cats = append(cats, "extra")
	}
	return append(cats, "paths")
}

// Show returns a compact listing of a category (all when empty).
func (c *Checker) Show(category string) string {
	cats := c.Categories()
	if category != "" {
		if !contains(cats, category) {
			return fmt.Sprintf("unknown category %q; available: %s", category, strings.Join(cats, ", "))
		}
		cats = []string{category}
	}
	var sb strings.Builder
	for _, cat := range cats {
		fmt.Fprintf(&sb, "[%s]\n", cat)
		switch cat {
		case "paths":
			for _, p := range c.paths.pats {
				fmt.Fprintf(&sb, "  deny %s\n", p)
			}
		case "extra":
			for _, n := range c.extraOrder {
				fmt.Fprintf(&sb, "  %s %s\n", n, c.extra[n].doc())
			}
		default:
			var names []string
			for n, r := range c.rules {
				if r.Category == cat {
					names = append(names, n)
				}
			}
			sort.Strings(names)
			for _, n := range names {
				fmt.Fprintf(&sb, "  %s %s\n", n, c.rules[n].doc())
			}
		}
	}
	return strings.TrimRight(sb.String(), "\n")
}

type insertion struct {
	off  int
	text string
}

// applyInserts inserts text at byte offsets of the original string.
func applyInserts(cmd string, ins []insertion) string {
	sort.SliceStable(ins, func(i, j int) bool { return ins[i].off > ins[j].off })
	for _, in := range ins {
		if in.off >= 0 && in.off <= len(cmd) {
			cmd = cmd[:in.off] + in.text + cmd[in.off:]
		}
	}
	return cmd
}
