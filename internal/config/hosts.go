package config

import (
	"fmt"
	"regexp"
	"sort"
)

var aliasRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidAlias reports whether alias is an acceptable host alias.
func ValidAlias(alias string) bool { return aliasRE.MatchString(alias) }

// Host returns the host configured under alias.
func (c *Config) Host(alias string) (Host, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	h, ok := c.Hosts[alias]
	return h, ok
}

// HostNames returns all configured aliases, sorted.
func (c *Config) HostNames() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]string, 0, len(c.Hosts))
	for name := range c.Hosts {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// SetHost adds or replaces a host after validating alias and enum fields.
// It only changes the in-memory set; see SaveHost for persistence.
func (c *Config) SetHost(alias string, h Host) error {
	if !ValidAlias(alias) {
		return fmt.Errorf("invalid host alias %q (allowed: letters, digits, '.', '_', '-'; max 64 chars)", alias)
	}
	if err := validateHost(h); err != nil {
		return fmt.Errorf("hosts.%s.%w", alias, err)
	}
	h.Identity = ExpandHome(h.Identity)
	h.KnownHosts = ExpandHome(h.KnownHosts)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Hosts == nil {
		c.Hosts = map[string]Host{}
	}
	c.Hosts[alias] = h
	return nil
}

// RemoveHost deletes alias and reports whether it existed.
func (c *Config) RemoveHost(alias string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.Hosts[alias]
	delete(c.Hosts, alias)
	return ok
}

// SavePath is the file host changes are persisted to.
func (c *Config) SavePath() string {
	if c.Path != "" {
		return c.Path
	}
	return DefaultPath()
}
