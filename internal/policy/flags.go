package policy

import "strings"

// positional returns up to max leading non-flag arguments, skipping the
// values of valFlags.
func positional(args, valFlags []string, max int) []string {
	var out []string
	for i := 0; i < len(args) && len(out) < max; i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			if contains(valFlags, a) {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	if len(out) > max {
		out = out[:max]
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// isCluster reports whether a is a short-option cluster like -nx.
func isCluster(a string) bool {
	if len(a) < 2 || a[0] != '-' || a[1] == '-' {
		return false
	}
	for _, c := range a[1:] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// matchFlag matches one argument against a flag pattern; see Rule.DenyFlags.
func matchFlag(arg, f string) bool {
	switch {
	case strings.HasSuffix(f, "*"):
		return strings.HasPrefix(arg, strings.TrimSuffix(f, "*"))
	case strings.HasPrefix(f, "--"):
		if !strings.HasPrefix(arg, "--") {
			return false
		}
		name := arg
		if i := strings.IndexByte(arg, '='); i >= 0 {
			name = arg[:i]
		}
		return name == f || (len(name) >= 3 && strings.HasPrefix(f, name))
	case len(f) == 2 && f[0] == '-':
		return isCluster(arg) && strings.IndexByte(arg[1:], f[1]) >= 0
	}
	return arg == f
}

func hasFlag(args []string, f string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if matchFlag(a, f) {
			return true
		}
	}
	return false
}

func hasAny(args []string, fl ...string) bool {
	for _, f := range fl {
		if hasFlag(args, f) {
			return true
		}
	}
	return false
}

// nonFlags returns arguments that are not options (everything after "--"
// included). Value-taking flags are not understood; use for coarse checks.
func nonFlags(args []string) []string {
	var out []string
	for i, a := range args {
		if a == "--" {
			out = append(out, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			out = append(out, a)
		}
	}
	return out
}
