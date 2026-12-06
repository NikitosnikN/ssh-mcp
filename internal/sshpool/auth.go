package sshpool

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// loadIdentities parses private key files, skipping unusable ones with a note.
func loadIdentities(files []string) ([]ssh.Signer, []string) {
	var signers []ssh.Signer
	var notes []string
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f] {
			continue
		}
		seen[f] = true
		data, err := os.ReadFile(f)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				notes = append(notes, fmt.Sprintf("identity file %s does not exist", f))
			} else {
				notes = append(notes, fmt.Sprintf("identity file %s: %v", f, err))
			}
			continue
		}
		s, err := ssh.ParsePrivateKey(data)
		if err != nil {
			var pm *ssh.PassphraseMissingError
			if errors.As(err, &pm) {
				notes = append(notes, fmt.Sprintf("identity file %s is passphrase-protected (passphrases are not supported; add the key to ssh-agent)", f))
			} else {
				notes = append(notes, fmt.Sprintf("identity file %s: %v", f, err))
			}
			continue
		}
		signers = append(signers, s)
	}
	return signers, notes
}

// collectSigners returns agent signers followed by file signers, deduplicated.
func collectSigners(sock string, files []ssh.Signer) []ssh.Signer {
	var out []ssh.Signer
	seen := map[string]bool{}
	add := func(s ssh.Signer) {
		k := string(s.PublicKey().Marshal())
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	if sock != "" {
		if ag := sharedAgent(sock); ag != nil {
			if ss, err := ag.signers(); err == nil {
				for _, s := range ss {
					add(s)
				}
			}
		}
	}
	for _, s := range files {
		add(s)
	}
	return out
}

// agentConn is a lazily (re)dialed ssh-agent connection shared per socket path
// so that repeated Resolve calls do not leak connections.
type agentConn struct {
	sock string
	mu   sync.Mutex
	conn net.Conn
	cl   agent.ExtendedAgent
}

var (
	agentsMu sync.Mutex
	agents   = map[string]*agentConn{}
)

func sharedAgent(sock string) *agentConn {
	agentsMu.Lock()
	defer agentsMu.Unlock()
	a := agents[sock]
	if a == nil {
		a = &agentConn{sock: sock}
		agents[sock] = a
	}
	return a
}

func (a *agentConn) signers() ([]ssh.Signer, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for attempt := 0; attempt < 2; attempt++ {
		if a.cl == nil {
			c, err := net.Dial("unix", a.sock)
			if err != nil {
				return nil, err
			}
			a.conn, a.cl = c, agent.NewClient(c)
		}
		ss, err := a.cl.Signers()
		if err == nil {
			return ss, nil
		}
		_ = a.conn.Close()
		a.conn, a.cl = nil, nil
	}
	return nil, errors.New("ssh-agent unavailable")
}

// CloseAgents closes the cached ssh-agent connections.
func CloseAgents() {
	agentsMu.Lock()
	defer agentsMu.Unlock()
	for k, a := range agents {
		a.mu.Lock()
		if a.conn != nil {
			_ = a.conn.Close()
		}
		a.mu.Unlock()
		delete(agents, k)
	}
}
