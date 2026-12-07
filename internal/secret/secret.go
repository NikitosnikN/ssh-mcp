// Package secret resolves host credentials (passwords, key passphrases) from
// references kept in the config. The config never stores plaintext secrets;
// it stores one of:
//
//	keyring        OS keychain (macOS Keychain, Secret Service on Linux),
//	               service "ssh-mcp", account "<alias>/<kind>"
//	env:NAME       environment variable of the server process
//	file:/path     file contents (trailing newline trimmed); should be 0600
package secret

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zalando/go-keyring"
)

// Service is the keyring service name used for all ssh-mcp secrets.
const Service = "ssh-mcp"

// Kinds of secrets stored per host.
const (
	KindPassword   = "password"
	KindPassphrase = "passphrase"
)

// RefKeyring is the reference value meaning "stored in the OS keychain".
const RefKeyring = "keyring"

// ErrNotFound is returned when a referenced secret does not exist.
var ErrNotFound = errors.New("secret not found")

// Keyring is the OS keychain backend; replaced in tests.
type Keyring interface {
	Set(service, account, secret string) error
	Get(service, account string) (string, error)
	Delete(service, account string) error
}

type osKeyring struct{}

func (osKeyring) Set(s, a, v string) error        { return keyring.Set(s, a, v) }
func (osKeyring) Get(s, a string) (string, error) { return keyring.Get(s, a) }
func (osKeyring) Delete(s, a string) error        { return keyring.Delete(s, a) }

// Backend is the keyring used by Resolve, Store and Delete.
var Backend Keyring = osKeyring{}

// Account returns the keyring account name for a host secret.
func Account(alias, kind string) string { return alias + "/" + kind }

// ValidRef reports whether ref is empty or a well-formed reference.
func ValidRef(ref string) error {
	switch {
	case ref == "", ref == RefKeyring:
		return nil
	case strings.HasPrefix(ref, "env:"):
		if strings.TrimPrefix(ref, "env:") == "" {
			return errors.New("env: reference needs a variable name")
		}
		return nil
	case strings.HasPrefix(ref, "file:"):
		if strings.TrimPrefix(ref, "file:") == "" {
			return errors.New("file: reference needs a path")
		}
		return nil
	}
	// The value is deliberately not echoed: a plaintext secret pasted by
	// mistake must not end up in logs or error messages.
	return errors.New("invalid secret reference (want keyring, env:NAME or file:/path; plaintext secrets are not allowed in the config)")
}

// Resolve returns the secret a reference points to. An empty ref yields "".
func Resolve(ref, alias, kind string) (string, error) {
	if err := ValidRef(ref); err != nil {
		return "", err
	}
	switch {
	case ref == "":
		return "", nil
	case ref == RefKeyring:
		v, err := Backend.Get(Service, Account(alias, kind))
		if errors.Is(err, keyring.ErrNotFound) {
			return "", fmt.Errorf("%w: keyring %s/%s", ErrNotFound, Service, Account(alias, kind))
		}
		if err != nil {
			return "", fmt.Errorf("keyring: %w", err)
		}
		return v, nil
	case strings.HasPrefix(ref, "env:"):
		name := strings.TrimPrefix(ref, "env:")
		v, ok := os.LookupEnv(name)
		if !ok {
			return "", fmt.Errorf("%w: environment variable %s is not set", ErrNotFound, name)
		}
		return v, nil
	default:
		p := expandHome(strings.TrimPrefix(ref, "file:"))
		b, err := os.ReadFile(p) //nolint:gosec // operator-configured path
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: file %s", ErrNotFound, p)
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
}

// Store saves a secret in the OS keychain and returns the reference to put
// in the config.
func Store(alias, kind, value string) (string, error) {
	if err := Backend.Set(Service, Account(alias, kind), value); err != nil {
		return "", fmt.Errorf("keyring: %w (use a file: or env: reference instead)", err)
	}
	return RefKeyring, nil
}

// Delete removes a keyring secret; missing secrets are not an error.
func Delete(alias, kind string) error {
	err := Backend.Delete(Service, Account(alias, kind))
	if err == nil || errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return fmt.Errorf("keyring: %w", err)
}

// Mem is an in-memory Keyring for tests.
type Mem struct{ M map[string]string }

func (m *Mem) Set(s, a, v string) error {
	if m.M == nil {
		m.M = map[string]string{}
	}
	m.M[s+"\x00"+a] = v
	return nil
}

func (m *Mem) Get(s, a string) (string, error) {
	v, ok := m.M[s+"\x00"+a]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}

func (m *Mem) Delete(s, a string) error {
	if _, ok := m.M[s+"\x00"+a]; !ok {
		return keyring.ErrNotFound
	}
	delete(m.M, s+"\x00"+a)
	return nil
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, p[1:])
	}
	return p
}
