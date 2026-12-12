// Package config loads the ssh-mcp YAML configuration.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the root of ~/.config/ssh-mcp/config.yaml.
type Config struct {
	Defaults Defaults        `yaml:"defaults"`
	Hosts    map[string]Host `yaml:"hosts"`
	Policy   Policy          `yaml:"policy"`
	HTTP     HTTP            `yaml:"http"`
	Audit    Audit           `yaml:"audit"`
	Agents   Agents          `yaml:"agents"`
	Transfer Transfer        `yaml:"transfer"`
	// Forwards are named port-forward presets (ssh-mcp forward open <name>).
	Forwards map[string]ForwardPreset `yaml:"forwards"`

	// Path is the file the config was loaded from ("" when defaults only).
	Path string `yaml:"-"`

	// mu guards Hosts once the config is in use. Direct access to Hosts is
	// only safe while loading or before an engine is started; afterwards use
	// Host, HostNames, SetHost and RemoveHost. Config is always used by pointer.
	mu sync.RWMutex
}

// Agents configures what MCP clients (agents) may change at runtime.
type Agents struct {
	// ManageHosts lets MCP clients add and remove hosts (off by default).
	ManageHosts bool `yaml:"manage_hosts"`
	// MaxMode is the max_mode ceiling written to hosts added by agents
	// ("standard" when empty).
	MaxMode string `yaml:"max_mode"`
	// RemoteForwards lets MCP clients open remote (ssh -R) forwards, which
	// expose a local address to the host (off by default).
	RemoteForwards bool `yaml:"remote_forwards"`
}

type Defaults struct {
	Mode               string       `yaml:"mode"` // standard | readonly | full
	IdleTTL            Duration     `yaml:"idle_ttl"`
	PersistSessions    bool         `yaml:"persist_sessions"`
	Storage            Storage      `yaml:"storage"`
	Output             OutputLimits `yaml:"output"`
	MaxParallel        int          `yaml:"max_parallel"`
	CommandTimeout     Duration     `yaml:"command_timeout"`
	KeepAlive          Duration     `yaml:"keepalive"`
	ConnectTimeout     Duration     `yaml:"connect_timeout"`
	MaxConnsPerHost    int          `yaml:"max_conns_per_host"`
	MaxChannelsPerConn int          `yaml:"max_channels_per_conn"`
}

type Storage struct {
	Dir       string   `yaml:"dir"`        // base dir; session dirs are <dir>/ssh-mcp-<sid>
	MaxSize   ByteSize `yaml:"max_size"`   // global limit across all session dirs
	InlineMax ByteSize `yaml:"inline_max"` // outputs below this are kept in memory
}

type OutputLimits struct {
	MaxLines int      `yaml:"max_lines"` // per command
	MaxBytes ByteSize `yaml:"max_bytes"` // per command
	MaxTotal ByteSize `yaml:"max_total"` // per call
}

type Host struct {
	Address  string `yaml:"address"`
	Port     int    `yaml:"port"`
	User     string `yaml:"user"`
	Identity string `yaml:"identity"`
	// Password and Passphrase are secret references, never plaintext:
	// "keyring" (OS keychain, service "ssh-mcp", account "<alias>/password"
	// or "<alias>/passphrase"), "env:NAME" or "file:/path".
	Password   string       `yaml:"password,omitempty"`
	Passphrase string       `yaml:"passphrase,omitempty"` // for an encrypted Identity key
	SSHConfig  string       `yaml:"ssh_config"`           // Host alias in ~/.ssh/config to take settings from
	ProxyJump  string       `yaml:"proxy_jump"`
	KnownHosts string       `yaml:"known_hosts"`
	Mode       string       `yaml:"mode"`     // starting mode for new sessions
	MaxMode    string       `yaml:"max_mode"` // ceiling the agent cannot exceed
	Readonly   ReadonlyOpts `yaml:"readonly"`
	// Origin is "agent" for hosts added by MCP clients; such hosts may be
	// replaced or removed by agents, all others only by the operator.
	Origin string `yaml:"origin,omitempty"`
}

type ReadonlyOpts struct {
	Sandbox string `yaml:"sandbox"` // auto | bwrap | none
}

type Policy struct {
	ExtraAllow []AllowRule `yaml:"extra_allow"`
	DenyPaths  []string    `yaml:"deny_paths"`
}

// AllowRule extends the readonly allowlist with a user-defined command.
type AllowRule struct {
	Cmd     string   `yaml:"cmd"`
	Require []string `yaml:"require"` // all of these args must be present
	Sub     []string `yaml:"sub"`     // allowed first non-flag argument (empty = any)
	Deny    []string `yaml:"deny"`    // forbidden args/flags (prefix match)
}

type HTTP struct {
	Listen     string `yaml:"listen"`
	TLSCert    string `yaml:"tls_cert"`
	TLSKey     string `yaml:"tls_key"`
	TokensFile string `yaml:"tokens_file"`
}

type Audit struct {
	File string `yaml:"file"`
}

// Default returns a config with all defaults filled in and no hosts.
func Default() *Config {
	home, _ := os.UserHomeDir()
	return &Config{
		Defaults: Defaults{
			Mode:               "standard",
			IdleTTL:            Duration(30 * time.Minute),
			Storage:            Storage{Dir: os.TempDir(), MaxSize: 1 << 30, InlineMax: 64 << 10},
			Output:             OutputLimits{MaxLines: 60, MaxBytes: 8 << 10, MaxTotal: 24 << 10},
			MaxParallel:        8,
			CommandTimeout:     Duration(60 * time.Second),
			KeepAlive:          Duration(15 * time.Second),
			ConnectTimeout:     Duration(10 * time.Second),
			MaxConnsPerHost:    3,
			MaxChannelsPerConn: 8,
		},
		Hosts: map[string]Host{},
		HTTP:  HTTP{Listen: "127.0.0.1:7422"},
		Audit: Audit{File: filepath.Join(home, ".local", "state", "ssh-mcp", "audit.jsonl")},
	}
}

// DefaultPath returns $SSH_MCP_CONFIG or ~/.config/ssh-mcp/config.yaml.
func DefaultPath() string {
	if p := os.Getenv("SSH_MCP_CONFIG"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "ssh-mcp", "config.yaml")
}

// Load reads the config at path. A missing file yields defaults.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		path = DefaultPath()
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	cfg.Path = path
	if cfg.Hosts == nil {
		cfg.Hosts = map[string]Host{}
	}
	cfg.Defaults.Storage.Dir = ExpandHome(cfg.Defaults.Storage.Dir)
	cfg.Audit.File = ExpandHome(cfg.Audit.File)
	cfg.HTTP.TokensFile = ExpandHome(cfg.HTTP.TokensFile)
	cfg.Transfer.expand()
	for name, h := range cfg.Hosts {
		h.Identity = ExpandHome(h.Identity)
		h.KnownHosts = ExpandHome(h.KnownHosts)
		cfg.Hosts[name] = h
	}
	return cfg, cfg.Validate()
}

// Validate checks enum fields.
func (c *Config) Validate() error {
	if !validMode(c.Defaults.Mode, false) {
		return fmt.Errorf("defaults.mode: invalid mode %q", c.Defaults.Mode)
	}
	if !validMode(c.Agents.MaxMode, true) {
		return fmt.Errorf("agents.max_mode: invalid mode %q", c.Agents.MaxMode)
	}
	if err := c.validateForwards(); err != nil {
		return err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for name, h := range c.Hosts {
		if err := validateHost(h); err != nil {
			return fmt.Errorf("hosts.%s.%w", name, err)
		}
	}
	return nil
}

// validateHost checks the enum fields of h. Errors start with the field name.
func validateHost(h Host) error {
	if !validMode(h.Mode, true) {
		return fmt.Errorf("mode: invalid mode %q", h.Mode)
	}
	if !validMode(h.MaxMode, true) {
		return fmt.Errorf("max_mode: invalid mode %q", h.MaxMode)
	}
	switch h.Readonly.Sandbox {
	case "", "auto", "bwrap", "none":
	default:
		return fmt.Errorf("readonly.sandbox: invalid value %q", h.Readonly.Sandbox)
	}
	return nil
}

func validMode(m string, allowEmpty bool) bool {
	switch m {
	case "standard", "readonly", "full":
		return true
	case "":
		return allowEmpty
	}
	return false
}

// ExpandHome replaces a leading ~ with the user's home directory.
func ExpandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, p[1:])
	}
	return p
}

// Duration is a time.Duration that unmarshals from strings like "30m".
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q", n.Value)
	}
	*d = Duration(v)
	return nil
}

// ByteSize unmarshals from strings like "1GiB", "64KiB", "8KB" or plain numbers.
type ByteSize int64

func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseByteSize(n.Value)
	if err != nil {
		return err
	}
	*b = ByteSize(v)
	return nil
}

func ParseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	units := []struct {
		suffix string
		mult   int64
	}{
		{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10},
		{"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1},
	}
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			n, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, u.suffix)), 64)
			if err != nil {
				return 0, fmt.Errorf("invalid size %q", s)
			}
			return int64(n * float64(u.mult)), nil
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n, nil
}
