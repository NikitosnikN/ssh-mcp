package engine

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// builtinDenyLocal are local paths a restricted caller never copies from or
// to: credentials, ssh-mcp's own config and state, and files whose change
// would run code at the next login. "~/" is the home directory; "**" spans
// directories; "dir/**" also matches dir itself.
var builtinDenyLocal = []string{
	"~/.ssh/**", "**/.ssh/**", "**/id_rsa", "**/id_dsa", "**/id_ecdsa", "**/id_ed25519", "**/privkey*.pem",
	"~/.config/ssh-mcp/**", "~/.local/state/ssh-mcp/**",
	"~/.gnupg/**", "~/.aws/**", "~/.azure/**", "~/.config/gcloud/**", "~/.kube/**", "~/.docker/config.json",
	"~/.netrc", "~/.git-credentials", "~/.config/gh/**", "~/.npmrc", "~/.pypirc", "~/.password-store/**",
	"~/.local/share/keyrings/**", "~/Library/Keychains/**",
	"~/.bashrc", "~/.bash_profile", "~/.bash_login", "~/.bash_logout", "~/.profile", "~/.zshrc", "~/.zshenv",
	"~/.zprofile", "~/.zlogin", "~/.config/fish/**", "~/.config/autostart/**", "~/.config/systemd/**",
	"~/.config/environment.d/**", "~/Library/LaunchAgents/**", "~/.pam_environment",
	"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/**",
}

// restrictedLocal reports whether local paths of c are checked: agents (MCP)
// and token holders, who may not otherwise have access to this machine. The
// local CLI operator already has a shell here.
func restrictedLocal(c core.Caller) bool {
	return c.Client == core.ClientMCP || c.Namespace != ""
}

// localPath turns a request path into an absolute, cleaned local path,
// keeping a trailing slash (it means "into this directory").
func localPath(p string) (string, error) {
	if p == "" {
		return "", core.Errf(core.ErrBadRequest, "local path required")
	}
	slash := strings.HasSuffix(p, "/")
	p = config.ExpandHome(p)
	if !filepath.IsAbs(p) {
		return "", core.Errf(core.ErrBadRequest, "local path %q must be absolute (or start with ~/)", p)
	}
	p = filepath.Clean(p)
	if slash && p != "/" {
		p += "/"
	}
	return p, nil
}

// realLocal resolves symlinks in p; a path that does not exist yet is
// resolved through its nearest existing parent.
func realLocal(p string) string {
	rest := ""
	cur := filepath.Clean(p)
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Join(cur, rest)
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// checkLocal vets a local path for a restricted caller: it must lie under
// one of transfer.local_roots and match none of the deny patterns, after
// symlinks are resolved.
func (e *Engine) checkLocal(p string, write bool) error {
	real := realLocal(p)
	verb := "read"
	if write {
		verb = "write"
	}
	if !e.underLocalRoot(real) {
		return core.Errf(core.ErrForbidden, "local %s of %s denied: outside transfer.local_roots (%s)",
			verb, p, strings.Join(e.localRoots(), ", "))
	}
	for _, cand := range []string{p, real} {
		if pat, ok := e.deniedLocal(cand); ok {
			return core.Errf(core.ErrForbidden, "local %s of %s denied: sensitive path (%s)", verb, p, pat)
		}
	}
	return nil
}

func (e *Engine) localRoots() []string {
	if roots := e.cfg.Transfer.LocalRoots; len(roots) > 0 {
		return roots
	}
	home, _ := os.UserHomeDir()
	return []string{home, os.TempDir()}
}

func (e *Engine) underLocalRoot(real string) bool {
	for _, r := range e.localRoots() {
		if r == "" {
			continue
		}
		root := realLocal(r)
		if real == root || strings.HasPrefix(real, strings.TrimSuffix(root, string(filepath.Separator))+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// deniedLocal matches p against the built-in and configured deny patterns
// and the files ssh-mcp itself depends on (config, tokens, audit log,
// identity keys of the hosts).
func (e *Engine) deniedLocal(p string) (string, bool) {
	exact := []string{e.cfg.Path, e.cfg.HTTP.TokensFile, e.cfg.Audit.File}
	for _, name := range e.cfg.HostNames() {
		if h, ok := e.cfg.Host(name); ok && h.Identity != "" {
			exact = append(exact, h.Identity)
		}
	}
	for _, x := range exact {
		if x != "" && (p == x || p == realLocal(x)) {
			return x, true
		}
	}
	for _, pat := range append(append([]string{}, builtinDenyLocal...), e.cfg.Transfer.DenyLocal...) {
		if localGlob(pat).MatchString(p) {
			return pat, true
		}
	}
	return "", false
}

var (
	globMu    sync.Mutex
	globCache = map[string]*regexp.Regexp{}
)

// localGlob compiles a deny pattern ("*" within a segment, "**" across
// segments, leading "~/" = home directory, "dir/**" also matches dir).
func localGlob(pat string) *regexp.Regexp {
	globMu.Lock()
	defer globMu.Unlock()
	if re, ok := globCache[pat]; ok {
		return re
	}
	p := config.ExpandHome(pat)
	var sb strings.Builder
	sb.WriteString("^")
	if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "**") {
		sb.WriteString("(?:.*/)?")
	}
	for i := 0; i < len(p); i++ {
		switch {
		case strings.HasPrefix(p[i:], "/**") && i+3 == len(p):
			sb.WriteString("(?:/.*)?")
			i += 2
		case strings.HasPrefix(p[i:], "**/"):
			sb.WriteString("(?:.*/)?")
			i += 2
		case strings.HasPrefix(p[i:], "**"):
			sb.WriteString(".*")
			i++
		case p[i] == '*':
			sb.WriteString("[^/]*")
		case p[i] == '?':
			sb.WriteString("[^/]")
		default:
			sb.WriteString(regexp.QuoteMeta(p[i : i+1]))
		}
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		re = regexp.MustCompile(`^\x00$`) // never matches; patterns are quoted, so unreachable
	}
	globCache[pat] = re
	return re
}
