package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"gopkg.in/yaml.v3"
)

// fileMu serializes read-modify-write cycles on config files in this process.
var fileMu sync.Mutex

// hostYAML is Host with every empty field omitted.
type hostYAML struct {
	Address    string        `yaml:"address,omitempty"`
	Port       int           `yaml:"port,omitempty"`
	User       string        `yaml:"user,omitempty"`
	Identity   string        `yaml:"identity,omitempty"`
	Password   string        `yaml:"password,omitempty"`
	Passphrase string        `yaml:"passphrase,omitempty"`
	SSHConfig  string        `yaml:"ssh_config,omitempty"`
	ProxyJump  string        `yaml:"proxy_jump,omitempty"`
	KnownHosts string        `yaml:"known_hosts,omitempty"`
	Mode       string        `yaml:"mode,omitempty"`
	MaxMode    string        `yaml:"max_mode,omitempty"`
	Readonly   *readonlyYAML `yaml:"readonly,omitempty"`
	Origin     string        `yaml:"origin,omitempty"`
}

type readonlyYAML struct {
	Sandbox string `yaml:"sandbox"`
}

func hostNode(h Host) (*yaml.Node, error) {
	out := hostYAML{
		Address: h.Address, Port: h.Port, User: h.User, Identity: h.Identity,
		Password: h.Password, Passphrase: h.Passphrase, SSHConfig: h.SSHConfig,
		ProxyJump: h.ProxyJump, KnownHosts: h.KnownHosts, Mode: h.Mode, MaxMode: h.MaxMode,
		Origin: h.Origin,
	}
	if h.Readonly.Sandbox != "" {
		out.Readonly = &readonlyYAML{Sandbox: h.Readonly.Sandbox}
	}
	var n yaml.Node
	if err := n.Encode(out); err != nil {
		return nil, err
	}
	return &n, nil
}

// SaveHost adds or replaces hosts.<alias> in the YAML file at path ("" means
// DefaultPath), preserving comments and all other sections. The file and its
// directory are created when missing.
func SaveHost(path, alias string, h Host) error {
	if !ValidAlias(alias) {
		return fmt.Errorf("invalid host alias %q", alias)
	}
	if err := validateHost(h); err != nil {
		return fmt.Errorf("hosts.%s.%w", alias, err)
	}
	node, err := hostNode(h)
	if err != nil {
		return err
	}
	return edit(path, true, func(root *yaml.Node) bool {
		hosts := mapValue(root, "hosts", true)
		if old := mapValue(hosts, alias, false); old != nil {
			node.HeadComment, node.LineComment, node.FootComment = old.HeadComment, old.LineComment, old.FootComment
		}
		setMapValue(hosts, alias, node)
		return true
	})
}

// DeleteHost removes hosts.<alias> from the YAML file at path ("" means
// DefaultPath). A missing file or alias is not an error and writes nothing.
func DeleteHost(path, alias string) error {
	return edit(path, false, func(root *yaml.Node) bool {
		hosts := mapValue(root, "hosts", false)
		if hosts == nil || hosts.Kind != yaml.MappingNode {
			return false
		}
		for i := 0; i+1 < len(hosts.Content); i += 2 {
			if hosts.Content[i].Value == alias {
				hosts.Content = append(hosts.Content[:i], hosts.Content[i+2:]...)
				return true
			}
		}
		return false
	})
}

// edit loads the document at path, applies fn to the root mapping and writes
// the result back atomically when fn reports a change.
func edit(path string, create bool, fn func(root *yaml.Node) bool) error {
	if path == "" {
		path = DefaultPath()
	}
	fileMu.Lock()
	defer fileMu.Unlock()

	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	var doc yaml.Node
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if !create {
			return nil
		}
	case err != nil:
		return err
	default:
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
	}
	if doc.Kind == 0 { // empty or missing file
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("%s: top level is not a mapping", path)
	}
	if !fn(root) {
		return nil
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return writeAtomic(path, buf.Bytes())
}

// mapValue returns the value stored under key in mapping m. With create it
// adds (or converts a null/empty value into) an empty mapping.
func mapValue(m *yaml.Node, key string, create bool) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != key {
			continue
		}
		v := m.Content[i+1]
		if create && v.Kind != yaml.MappingNode {
			v = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			m.Content[i+1] = v
		}
		return v
	}
	if !create {
		return nil
	}
	v := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
	return v
}

func setMapValue(m *yaml.Node, key string, v *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = v
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
}

// writeAtomic replaces path via a temp file in the same directory, keeping
// the mode of an existing file (0600 for new ones; new directories are 0700).
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
