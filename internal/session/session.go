// Package session holds the server-side state of ssh-mcp sessions: cwd, env,
// mode and the per-session output directory, plus the command wrapper that
// emulates a persistent shell on top of one-shot exec channels.
package session

import (
	"sync"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// Session is a logical context (cwd, env, mode) on top of a pooled SSH
// connection. All methods are safe for concurrent use.
type Session struct {
	ID      string
	Host    string
	Target  *sshpool.Target
	Created time.Time
	Default bool

	seq   int // creation order
	store *output.SessionStore
	clock func() time.Time

	mu       sync.Mutex
	cwd      string
	env      map[string]string
	mode     string
	lastUsed time.Time
	busy     int
	prev     map[string]string
}

func newSession(id, host string, t *sshpool.Target, mode string, st *output.SessionStore, now time.Time, clock func() time.Time) *Session {
	return &Session{
		ID: id, Host: host, Target: t, Created: now,
		store: st, clock: clock,
		env: map[string]string{}, mode: mode, lastUsed: now,
		prev: map[string]string{},
	}
}

// Store returns the session's output store (local directory).
func (s *Session) Store() *output.SessionStore { return s.store }

// Cwd returns the session working directory ("" = login directory).
func (s *Session) Cwd() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cwd
}

// SetCwd records a new working directory.
func (s *Session) SetCwd(cwd string) {
	s.mu.Lock()
	s.cwd = cwd
	s.mu.Unlock()
}

// Env returns a copy of the session environment.
func (s *Session) Env() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.env))
	for k, v := range s.env {
		out[k] = v
	}
	return out
}

// Mode returns the current mode (readonly, standard or full).
func (s *Session) Mode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mode
}

// LastUsed returns the time of the last activity.
func (s *Session) LastUsed() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastUsed
}

// Touch marks the session as used now.
func (s *Session) Touch() {
	s.mu.Lock()
	s.lastUsed = s.clock()
	s.mu.Unlock()
}

// Begin marks work in progress; a busy session is never reaped. Each Begin
// must be paired with End.
func (s *Session) Begin() {
	s.mu.Lock()
	s.busy++
	s.lastUsed = s.clock()
	s.mu.Unlock()
}

// End finishes work started with Begin.
func (s *Session) End() {
	s.mu.Lock()
	if s.busy > 0 {
		s.busy--
	}
	s.lastUsed = s.clock()
	s.mu.Unlock()
}

func (s *Session) isBusy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.busy > 0
}

// Prev returns the previous output of cmd in this session (for since_last).
func (s *Session) Prev(cmd string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.prev[cmd]
	return v, ok
}

// SetPrev remembers the output of cmd.
func (s *Session) SetPrev(cmd, out string) {
	s.mu.Lock()
	s.prev[cmd] = out
	s.mu.Unlock()
}

// setMode is used by Manager.Set after validation.
func (s *Session) setMode(m string) {
	s.mu.Lock()
	s.mode = m
	s.mu.Unlock()
}

// MergeEnv applies env to the session; an empty value unsets the variable.
// Names must already be validated with ValidEnvKey.
func (s *Session) MergeEnv(env map[string]string) {
	s.mu.Lock()
	for k, v := range env {
		if v == "" {
			delete(s.env, k)
		} else {
			s.env[k] = v
		}
	}
	s.mu.Unlock()
}

// Info is an immutable snapshot of a session.
type Info struct {
	ID, Host, Mode, Cwd string
	Env                 map[string]string
	Created, LastUsed   time.Time
	Default             bool
}

// Info returns a snapshot.
func (s *Session) Info() Info {
	return Info{
		ID: s.ID, Host: s.Host, Mode: s.Mode(), Cwd: s.Cwd(), Env: s.Env(),
		Created: s.Created, LastUsed: s.LastUsed(), Default: s.Default,
	}
}
