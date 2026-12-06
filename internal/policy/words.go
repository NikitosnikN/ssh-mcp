package policy

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// wordString renders a word into a plain string. Parts whose value is only
// known at run time ($x, $(..), `..`, $((..)), brace lists, $'..' escapes)
// become dynMark. static reports whether no such part occurred. Globs are
// kept literally.
func wordString(w *syntax.Word) (string, bool) {
	var sb strings.Builder
	static := true
	for _, p := range w.Parts {
		if !partString(p, false, &sb) {
			static = false
		}
	}
	return sb.String(), static
}

func partString(p syntax.WordPart, dq bool, sb *strings.Builder) bool {
	switch x := p.(type) {
	case *syntax.Lit:
		v := x.Value
		if !dq {
			if i := braceList(v); i >= 0 {
				sb.WriteString(unescape(v[:i], false))
				sb.WriteString(dynMark)
				return false
			}
		}
		sb.WriteString(unescape(v, dq))
		return true
	case *syntax.SglQuoted:
		if x.Dollar && strings.Contains(x.Value, `\`) {
			sb.WriteString(dynMark) // $'..' escapes are not decoded
			return false
		}
		sb.WriteString(x.Value)
		return true
	case *syntax.DblQuoted:
		ok := true
		for _, q := range x.Parts {
			if !partString(q, true, sb) {
				ok = false
			}
		}
		return ok
	default:
		sb.WriteString(dynMark)
		return false
	}
}

// braceList returns the index of an unescaped '{' that starts a brace
// expansion list ({a,b} or {1..3}), or -1.
func braceList(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '{':
			end := strings.IndexByte(s[i:], '}')
			if end < 0 {
				continue
			}
			body := s[i+1 : i+end]
			if strings.Contains(body, ",") || strings.Contains(body, "..") {
				return i
			}
		}
	}
	return -1
}

func unescape(s string, dq bool) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			n := s[i+1]
			if n == '\n' {
				i++
				continue
			}
			if !dq || n == '$' || n == '`' || n == '"' || n == '\\' {
				sb.WriteByte(n)
				i++
				continue
			}
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

// dangerousAssign reports whether setting name=value (prefix assignment,
// export, read) changes how later commands are resolved or executed.
func dangerousAssign(name, value string) bool {
	switch name {
	case "PAGER", "GIT_PAGER", "MANPAGER", "SYSTEMD_PAGER":
		return value != "cat"
	case "EDITOR", "VISUAL", "PATH", "IFS", "ENV", "PROMPT_COMMAND", "SHELLOPTS",
		"BASHOPTS", "CDPATH", "GLOBIGNORE", "PS4", "HISTFILE", "MAIL", "MAILPATH",
		"TERMINFO", "TERMCAP", "NODE_OPTIONS", "PERL5OPT", "PERL5LIB", "PYTHONSTARTUP",
		"PYTHONPATH", "RUBYOPT", "RUBYLIB", "GIT_SSH_COMMAND", "GIT_SSH",
		"GIT_EXTERNAL_DIFF", "GIT_ASKPASS", "SSH_ASKPASS", "SUDO_ASKPASS",
		"LESSOPEN", "LESSCLOSE", "AWKPATH", "AWKLIBPATH", "HOME", "TMPDIR":
		return true
	}
	return strings.HasPrefix(name, "LD_") || strings.HasPrefix(name, "BASH_") ||
		strings.HasPrefix(name, "GIT_CONFIG") || strings.HasPrefix(name, "DYLD_") ||
		strings.HasPrefix(name, "SHELL")
}

// isNumber reports whether s is a plain non-negative decimal number
// (optionally with a fraction).
func isNumber(s string) bool {
	if s == "" {
		return false
	}
	dot := false
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case c == '.' && !dot:
			dot = true
		default:
			return false
		}
	}
	return true
}

// assignName splits "NAME=value"; ok is false when s is not an assignment.
func assignName(s string) (name, val string, ok bool) {
	i := strings.IndexByte(s, '=')
	if i <= 0 {
		return "", "", false
	}
	for j, c := range s[:i] {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || j > 0 && c >= '0' && c <= '9') {
			return "", "", false
		}
	}
	return s[:i], s[i+1:], true
}
