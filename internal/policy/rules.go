package policy

import (
	"fmt"
	"strings"
)

// dynMark replaces any non-literal part of a word ($x, $(..), arithmetic,
// brace lists) in the argument strings handed to rules.
const dynMark = "\x00"

func hasDyn(a string) bool { return strings.Contains(a, dynMark) }

// violation is a rule failure. Rule is a short id like "no-inplace"; the
// walker prefixes it with "readonly:<cmd>:".
type violation struct{ Rule, Reason, Suggestion, Cmd string }

func (v *violation) Error() string { return v.Reason }

func vio(rule, reason, suggestion string) *violation {
	return &violation{Rule: rule, Reason: reason, Suggestion: suggestion}
}

// CheckFunc is a custom argument validator. args exclude the command name.
// Arguments with run-time parts contain dynMark.
type CheckFunc func(args []string, sandbox bool) error

// Rule describes how one allowlisted command may be called in readonly mode.
// To allow a command with no restrictions set only Names.
type Rule struct {
	Names    []string // command names sharing this rule
	Category string   // set by category(); shown by Show
	// Sub lists allowed leading non-flag arguments. An entry may have
	// several words ("compose ps"). Empty means no subcommand restriction.
	Sub []string
	// BareOK permits a call without any subcommand even when Sub is set.
	BareOK bool
	// ValFlags are flags that consume the next argument; they are skipped
	// when locating the subcommand (e.g. kubectl -n NS get ...).
	ValFlags []string
	// SubCheck holds extra validators keyed by the matched Sub entry.
	SubCheck map[string]CheckFunc
	// DenyFlags: "--long[=v]" (GNU abbreviations match), "-x" (short flag,
	// also inside clusters like -nx), "-long" (exact), or "prefix*".
	DenyFlags []string
	// DenyUnlessSandbox flags only write files; allowed under bwrap.
	DenyUnlessSandbox []string
	// DenyUnbounded flags run forever (tail -f); allowed under timeout.
	DenyUnbounded []string
	// DenyPrefix is plain prefix matching (user config rules).
	DenyPrefix []string
	// Require lists flags that must all be present.
	Require []string
	// DynOK lets a fully dynamic argument ($x) through the generic check.
	// Without it, restricted rules refuse such arguments because they could
	// expand to a denied flag. A flag with a dynamic part (-$x) is always
	// refused by restricted rules.
	DynOK bool
	Check CheckFunc
}

// category tags rules with a category and returns them.
func category(name string, rules ...Rule) []Rule {
	for i := range rules {
		rules[i].Category = name
	}
	return rules
}

// plain builds an unrestricted rule for the given commands.
func plain(names ...string) Rule { return Rule{Names: names} }

func (r *Rule) restricted(sandbox bool) bool {
	return len(r.DenyFlags) > 0 || len(r.DenyUnbounded) > 0 || len(r.DenyPrefix) > 0 ||
		len(r.Require) > 0 || r.Check != nil || (!sandbox && len(r.DenyUnlessSandbox) > 0)
}

func (r *Rule) apply(name string, args []string, sandbox, bounded bool) *violation {
	if r.restricted(sandbox) {
		for _, a := range args {
			if (!r.DynOK && a == dynMark) || strings.HasPrefix(a, "-"+dynMark) {
				return vio("dynamic-arg", name+": dynamic argument cannot be verified in readonly", "use a literal argument")
			}
		}
	}
	deny := r.DenyFlags
	if !sandbox {
		deny = append(append([]string{}, deny...), r.DenyUnlessSandbox...)
	}
	if !bounded {
		deny = append(append([]string{}, deny...), r.DenyUnbounded...)
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		for _, f := range deny {
			if matchFlag(a, f) {
				return vio("deny-flag:"+f, fmt.Sprintf("%s %s is not allowed in readonly (writes files, executes or never ends)", name, f),
					"drop "+f+", or use mode standard")
			}
		}
		for _, p := range r.DenyPrefix {
			if strings.HasPrefix(a, p) {
				return vio("deny-arg:"+p, fmt.Sprintf("%s: argument %q is denied by policy", name, a), "use mode standard")
			}
		}
	}
	for _, q := range r.Require {
		if !hasFlag(args, q) {
			return vio("require:"+q, fmt.Sprintf("%s requires %s in readonly", name, q), "add "+q)
		}
	}
	if len(r.Sub) > 0 {
		matched, v := r.matchSub(name, args)
		if v != nil {
			return v
		}
		if fn := r.SubCheck[matched]; fn != nil {
			if err := fn(args, sandbox); err != nil {
				return asVio(err, name)
			}
		}
	}
	if r.Check != nil {
		if err := r.Check(args, sandbox); err != nil {
			return asVio(err, name)
		}
	}
	return nil
}

func asVio(err error, name string) *violation {
	if v, ok := err.(*violation); ok {
		return v
	}
	return vio("check", name+": "+err.Error(), "use mode standard")
}

func (r *Rule) matchSub(name string, args []string) (string, *violation) {
	pos := positional(args, r.ValFlags, 3)
	if len(pos) == 0 {
		if r.BareOK {
			return "", nil
		}
		return "", vio("sub-required", name+" needs a read-only subcommand ("+subList(r.Sub)+")", "add one of the allowed subcommands")
	}
	for _, s := range r.Sub {
		w := strings.Fields(s)
		if len(pos) >= len(w) && strings.Join(pos[:len(w)], " ") == s {
			return s, nil
		}
	}
	shown := pos[0]
	if len(pos) > 1 {
		shown += " " + pos[1]
	}
	if hasDyn(shown) {
		shown = "<dynamic>"
	}
	return "", vio("sub:"+pos[0], fmt.Sprintf("%s %s is not allowed in readonly (allowed: %s)", name, shown, subList(r.Sub)),
		"use mode standard for state-changing commands")
}

func subList(sub []string) string {
	if len(sub) > 8 {
		return strings.Join(sub[:8], ", ") + ", ..."
	}
	return strings.Join(sub, ", ")
}

// doc is a compact one-line description for Show.
func (r *Rule) doc() string {
	var p []string
	if len(r.Sub) > 0 {
		p = append(p, "sub: "+strings.Join(r.Sub, "|"))
	}
	if d := append(append(append([]string{}, r.DenyFlags...), r.DenyUnlessSandbox...), r.DenyPrefix...); len(d) > 0 {
		p = append(p, "deny: "+strings.Join(d, " "))
	}
	if len(r.Require) > 0 {
		p = append(p, "require: "+strings.Join(r.Require, " "))
	}
	if r.Check != nil {
		p = append(p, "checked")
	}
	return strings.Join(p, "; ")
}
