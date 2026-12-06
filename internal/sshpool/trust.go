package sshpool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// strictHostKeys checks keys against a known_hosts file that is re-read on
// every handshake, so keys added by Trust take effect immediately and a
// missing file simply means "nothing is trusted yet".
func strictHostKeys(alias, path string) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		cb, err := knownhosts.New(path)
		if errors.Is(err, fs.ErrNotExist) {
			return &HostKeyError{Alias: alias, Addr: hostname, Fingerprint: ssh.FingerprintSHA256(key)}
		}
		if err != nil {
			return fmt.Errorf("read known_hosts %s: %w", path, err)
		}
		err = cb(hostname, remote, key)
		var ke *knownhosts.KeyError
		if errors.As(err, &ke) {
			return &HostKeyError{Alias: alias, Addr: hostname, Fingerprint: ssh.FingerprintSHA256(key), Changed: len(ke.Want) > 0}
		}
		return err
	}
}

var errStopHandshake = errors.New("sshpool: host key captured")

// Trust connects to t, fetches its host key and appends it to the known_hosts
// file (knownHostsPath, or t.KnownHosts when empty). It returns the SHA256
// fingerprint. A key that is already trusted is not duplicated; a different
// key on file is refused. Jump hosts must already be trusted.
func Trust(ctx context.Context, t *Target, knownHostsPath string) (string, error) {
	return trust(ctx, t, knownHostsPath, Options{})
}

func trust(ctx context.Context, t *Target, path string, o Options) (string, error) {
	if path == "" {
		path = t.KnownHosts
	}
	if path == "" {
		return "", errors.New("trust: no known_hosts path")
	}
	var got ssh.PublicKey
	probe := *t
	probe.Auth = nil
	probe.HostKeyCallback = func(_ string, _ net.Addr, k ssh.PublicKey) error {
		got = k
		return errStopHandshake
	}
	p := New(o)
	defer p.Close()
	_, _, err := p.dialTarget(ctx, &probe)
	if got == nil {
		if err == nil {
			err = errors.New("no host key received")
		}
		return "", fmt.Errorf("trust %s (%s): %w", t.Alias, t.Addr, err)
	}
	fp := ssh.FingerprintSHA256(got)

	// Already trusted?
	if cb, err := knownhosts.New(path); err == nil {
		err = cb(t.Addr, fakeAddr(t.Addr), got)
		var ke *knownhosts.KeyError
		switch {
		case err == nil:
			return fp, nil
		case errors.As(err, &ke) && len(ke.Want) > 0:
			return fp, fmt.Errorf("trust %s: a different host key is already on file in %s; refusing to replace it (remove the old entry manually if the change is expected)", t.Alias, path)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fp, err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fp, err
	}
	defer f.Close()
	line := knownhosts.Line([]string{knownhosts.Normalize(t.Addr)}, got) + "\n"
	if st, err := f.Stat(); err == nil && st.Size() > 0 {
		// Make sure we start on a fresh line.
		if b, err := os.ReadFile(path); err == nil && !bytes.HasSuffix(b, []byte("\n")) {
			line = "\n" + line
		}
	}
	if _, err := f.WriteString(line); err != nil {
		return fp, err
	}
	return fp, nil
}

type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }
