package policy

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// homeRe matches a home directory prefix ("~/" in patterns).
const homeRe = `(?:/root|/home/[^/]+)/`

// builtinSensitive are the default sensitive path patterns (glob syntax:
// "*" within a segment, "**" across segments, leading "~/" = any home).
var builtinSensitive = []string{
	"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-",
	"/etc/ssl/private/**",
	"/etc/ssh/ssh_host_*_key",
	"/etc/letsencrypt/live/**/privkey*.pem",
	"/etc/letsencrypt/archive/**/privkey*.pem",
	"**/.ssh/*_key",
	"~/.ssh/id_*",
	"**/.ssh/id_*",
	"~/.bash_history",
	"/root/.bash_history",
	"/proc/*/environ",
	"**/privkey*.pem",
}

// literalSensitive paths are also matched against arguments that contain
// glob characters (cat /etc/sha*).
var literalSensitive = []string{
	"/etc/shadow", "/etc/gshadow", "/root/.ssh/id_rsa", "/root/.ssh/id_ed25519",
	"/root/.bash_history",
}

type pathMatcher struct {
	res  []*regexp.Regexp
	pats []string
}

func newPathMatcher(extra []string) (*pathMatcher, error) {
	m := &pathMatcher{}
	for _, p := range append(append([]string{}, builtinSensitive...), extra...) {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		re, err := globToRegexp(p)
		if err != nil {
			return nil, fmt.Errorf("policy: deny_paths %q: %w", p, err)
		}
		m.res = append(m.res, re)
		m.pats = append(m.pats, p)
	}
	return m, nil
}

func globToRegexp(g string) (*regexp.Regexp, error) {
	var sb strings.Builder
	sb.WriteString("^")
	if strings.HasPrefix(g, "~/") {
		sb.WriteString(homeRe)
		g = g[2:]
	} else if !strings.Contains(g, "/") {
		sb.WriteString("(?:.*/)?") // bare name: match in any directory
	}
	for i := 0; i < len(g); i++ {
		switch c := g[i]; c {
		case '*':
			if i+1 < len(g) && g[i+1] == '*' {
				i++
				if i+1 < len(g) && g[i+1] == '/' {
					i++
					sb.WriteString("(?:.*/)?")
				} else {
					sb.WriteString(".*")
				}
			} else {
				sb.WriteString("[^/]*")
			}
		case '?':
			sb.WriteString("[^/]")
		default:
			sb.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	sb.WriteString("(?:/.*)?$") // a directory pattern covers its content
	return regexp.Compile(sb.String())
}

// match reports the pattern that makes p sensitive. The path is lexically
// normalized first; arguments with glob characters are tried against the
// literal list.
func (m *pathMatcher) match(p string) (string, bool) {
	if p == "" || hasDyn(p) {
		return "", false
	}
	if strings.HasPrefix(p, "~") && !strings.HasPrefix(p, "~/") && p != "~" {
		if i := strings.IndexByte(p, '/'); i > 0 { // ~user/...
			p = "/home/" + p[1:i] + p[i:]
		}
	}
	if strings.HasPrefix(p, "~/") {
		p = "/root/" + p[2:]
	}
	if strings.HasSuffix(p, ".pub") {
		return "", false
	}
	if strings.ContainsAny(p, "*?[") {
		if re := argGlob(p); re != nil {
			for _, l := range literalSensitive {
				if re.MatchString(l) {
					return l, true
				}
			}
		}
	}
	cp := path.Clean(p)
	for i, re := range m.res {
		if re.MatchString(cp) {
			return m.pats[i], true
		}
	}
	return "", false
}

func argGlob(p string) *regexp.Regexp {
	var sb strings.Builder
	sb.WriteString("^")
	for i := 0; i < len(p); i++ {
		switch c := p[i]; c {
		case '*':
			sb.WriteString("[^/]*")
		case '?':
			sb.WriteString("[^/]")
		case '[':
			j := strings.IndexByte(p[i:], ']')
			if j < 0 {
				sb.WriteString(`\[`)
				continue
			}
			sb.WriteString(p[i : i+j+1])
			i += j
		default:
			sb.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		return nil
	}
	return re
}

// argPaths yields candidate paths from one argument: the argument itself
// and the value of --opt=value.
func argPaths(a string) []string {
	if strings.HasPrefix(a, "-") {
		if i := strings.IndexByte(a, '='); i > 0 {
			return []string{a[i+1:]}
		}
		return nil
	}
	return []string{a}
}
