package sshpool

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kevinburke/ssh_config"
	"golang.org/x/crypto/ssh"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/secret"
)

// Target describes how to reach one SSH server.
type Target struct {
	Alias           string // config host alias, used in messages
	Addr            string // host:port
	User            string
	Auth            []ssh.AuthMethod
	HostKeyCallback ssh.HostKeyCallback
	Jump            *Target // ProxyJump hop; chained hops are allowed

	// KnownHosts is the known_hosts file used by HostKeyCallback; Trust
	// appends to it when no explicit path is given.
	KnownHosts string
	// AuthNote is appended to authentication failures (e.g. which identity
	// files were skipped and why).
	AuthNote string
}

// HostKeyError is returned (wrapped by the ssh handshake error) when the
// server's host key is unknown or has changed.
type HostKeyError struct {
	Alias       string
	Addr        string
	Fingerprint string
	Changed     bool // a different key is on file (possible MITM)
}

func (e *HostKeyError) Error() string {
	if e.Changed {
		return fmt.Sprintf("host key for %q (%s) CHANGED (now %s) - refusing to connect; if the change is expected, remove the old entry from known_hosts and run: ssh-mcp trust %s",
			e.Alias, e.Addr, e.Fingerprint, e.Alias)
	}
	return fmt.Sprintf("host key for %q (%s) is not trusted (%s); verify it, then run: ssh-mcp trust %s",
		e.Alias, e.Addr, e.Fingerprint, e.Alias)
}

// Resolver turns config.Host entries into Targets. The zero value uses no
// ssh-agent, no ssh_config and no default known_hosts, which is convenient for
// tests; Resolve (the package function) wires the real environment.
type Resolver struct {
	SSHConfigPath     string // ~/.ssh/config when using the package-level Resolve
	DefaultKnownHosts string // used when Host.KnownHosts is empty
	AuthSock          string // ssh-agent socket; empty disables the agent
	DefaultUser       string // used when neither config nor ssh_config has a user
}

// Resolve builds a Target for a config host using the real environment
// (~/.ssh/config, ~/.ssh/known_hosts, $SSH_AUTH_SOCK).
//
// Settings come from the ssh_config entry (Host.SSHConfig, or the alias when
// the host has no explicit address) and are overridden by explicit fields.
// Authentication order: ssh-agent, Host.Identity, ssh_config IdentityFiles
// (encrypted keys are unlocked with Host.Passphrase), then Host.Password
// (password and keyboard-interactive).
// Host keys are checked strictly against known_hosts.
func Resolve(alias string, h config.Host) (*Target, error) {
	home, _ := os.UserHomeDir()
	r := Resolver{
		SSHConfigPath:     filepath.Join(home, ".ssh", "config"),
		DefaultKnownHosts: filepath.Join(home, ".ssh", "known_hosts"),
		AuthSock:          os.Getenv("SSH_AUTH_SOCK"),
	}
	return r.Resolve(alias, h)
}

// Resolve is like the package-level Resolve with this resolver's environment.
func (r Resolver) Resolve(alias string, h config.Host) (*Target, error) {
	cfg, err := r.loadSSHConfig()
	if err != nil {
		return nil, err
	}
	lookup := h.SSHConfig
	if lookup == "" && h.Address == "" {
		lookup = alias
	}
	return r.resolve(alias, lookup, h, cfg, 0)
}

func (r Resolver) loadSSHConfig() (*ssh_config.Config, error) {
	if r.SSHConfigPath == "" {
		return nil, nil
	}
	f, err := os.Open(r.SSHConfigPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cfg, err := ssh_config.Decode(f)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", r.SSHConfigPath, err)
	}
	return cfg, nil
}

func sshCfgGet(cfg *ssh_config.Config, name, key string) string {
	if cfg == nil || name == "" {
		return ""
	}
	v, _ := cfg.Get(name, key)
	return v
}

func (r Resolver) resolve(alias, lookup string, h config.Host, cfg *ssh_config.Config, depth int) (*Target, error) {
	host := h.Address
	if host == "" {
		host = sshCfgGet(cfg, lookup, "HostName")
	}
	if host == "" {
		host = lookup // ssh uses the alias itself when HostName is absent
	}
	if host == "" {
		return nil, fmt.Errorf("host %q: no address configured", alias)
	}
	port := h.Port
	if port == 0 {
		if p := sshCfgGet(cfg, lookup, "Port"); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n <= 0 || n > 65535 {
				return nil, fmt.Errorf("host %q: invalid Port %q in ssh_config", alias, p)
			}
			port = n
		}
	}
	if port == 0 {
		port = 22
	}
	userName := h.User
	if userName == "" {
		userName = sshCfgGet(cfg, lookup, "User")
	}
	if userName == "" {
		userName = r.DefaultUser
	}
	if userName == "" {
		if u, err := user.Current(); err == nil {
			userName = u.Username
		}
	}

	knownHosts := h.KnownHosts
	if knownHosts == "" {
		knownHosts = r.DefaultKnownHosts
	}
	if knownHosts == "" {
		return nil, fmt.Errorf("host %q: no known_hosts file configured", alias)
	}
	t := &Target{
		Alias:           alias,
		Addr:            net.JoinHostPort(host, strconv.Itoa(port)),
		User:            userName,
		KnownHosts:      knownHosts,
		HostKeyCallback: strictHostKeys(alias, knownHosts),
	}

	// Identity files: explicit first, then ssh_config.
	var files []string
	if h.Identity != "" {
		files = append(files, config.ExpandHome(h.Identity))
	}
	if cfg != nil && lookup != "" {
		all, _ := cfg.GetAll(lookup, "IdentityFile")
		for _, f := range all {
			files = append(files, expandToken(f, host, userName))
		}
	}
	sock := r.AuthSock
	if ia := sshCfgGet(cfg, lookup, "IdentityAgent"); ia != "" {
		if strings.EqualFold(ia, "none") {
			sock = ""
		} else if ia != "SSH_AUTH_SOCK" {
			sock = expandToken(ia, host, userName)
		}
	}
	// The passphrase is only resolved when an identity file is encrypted.
	var passphrase func() (string, error)
	if h.Passphrase != "" {
		passphrase = func() (string, error) {
			return secret.Resolve(h.Passphrase, alias, secret.KindPassphrase)
		}
	}
	signers, notes := loadIdentities(files, passphrase)
	var password string
	if h.Password != "" {
		var perr error
		if password, perr = secret.Resolve(h.Password, alias, secret.KindPassword); perr != nil {
			return nil, fmt.Errorf("host %q: password: %w", alias, perr)
		}
	}
	if sock == "" && len(signers) == 0 && h.Password == "" {
		msg := fmt.Sprintf("host %q: no usable authentication: no ssh-agent, no readable identity key and no password (set identity:, password: or run ssh-agent)", alias)
		if len(notes) > 0 {
			msg += " (" + strings.Join(notes, "; ") + ")"
		}
		return nil, errors.New(msg)
	}
	if sock != "" || len(signers) > 0 {
		t.Auth = append(t.Auth, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			return collectSigners(sock, signers), nil
		}))
	}
	if h.Password != "" {
		t.Auth = append(t.Auth, passwordAuth(password)...)
	}
	if len(notes) > 0 {
		t.AuthNote = strings.Join(notes, "; ")
	}

	// ProxyJump: "a,b" means client -> a -> b -> target.
	pj := h.ProxyJump
	if pj == "" {
		pj = sshCfgGet(cfg, lookup, "ProxyJump")
	}
	if pj != "" && !strings.EqualFold(pj, "none") {
		if depth > 0 {
			return nil, fmt.Errorf("host %q: nested ProxyJump is not supported inside a jump host", alias)
		}
		var prev *Target
		for _, spec := range strings.Split(pj, ",") {
			spec = strings.TrimSpace(spec)
			if spec == "" {
				continue
			}
			hop, err := r.resolveHop(spec, h.KnownHosts, cfg)
			if err != nil {
				return nil, fmt.Errorf("host %q: proxy jump %q: %w", alias, spec, err)
			}
			hop.Jump = prev
			prev = hop
		}
		t.Jump = prev
	}
	return t, nil
}

// resolveHop parses [user@]host[:port], then fills the rest from ssh_config.
func (r Resolver) resolveHop(spec, knownHosts string, cfg *ssh_config.Config) (*Target, error) {
	hh := config.Host{KnownHosts: knownHosts}
	name := spec
	if i := strings.LastIndex(name, "@"); i >= 0 {
		hh.User, name = name[:i], name[i+1:]
	}
	if host, port, err := net.SplitHostPort(name); err == nil {
		n, perr := strconv.Atoi(port)
		if perr != nil {
			return nil, fmt.Errorf("invalid port %q", port)
		}
		hh.Port, name = n, host
	}
	return r.resolve(name, name, hh, cfg, 1)
}

func expandToken(s, host, userName string) string {
	s = config.ExpandHome(s)
	home, _ := os.UserHomeDir()
	return strings.NewReplacer("%d", home, "%h", host, "%r", userName, "%u", userName, "%%", "%").Replace(s)
}
