package session

import (
	"crypto/rand"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// Opts are the settings of Open and Set. Empty fields are left unchanged
// (Set) or defaulted (Open). In Env an empty value unsets the variable.
type Opts struct {
	Mode string
	Cwd  string
	Env  map[string]string
}

// Manager owns all sessions of the server.
type Manager struct {
	cfg     *config.Config
	pool    *sshpool.Pool
	store   *output.Store
	resolve func(alias string) (*sshpool.Target, error)

	mu       sync.Mutex
	clock    func() time.Time
	next     int
	sessions map[string]*Session
	defaults map[string]*Session // host alias -> implicit session
	hooks    []func(*Session)

	stopOnce sync.Once
	stop     chan struct{}
	wg       sync.WaitGroup
}

// New creates a manager. resolve turns a host alias into an SSH target.
func New(cfg *config.Config, pool *sshpool.Pool, store *output.Store, resolve func(alias string) (*sshpool.Target, error)) *Manager {
	return &Manager{
		cfg: cfg, pool: pool, store: store, resolve: resolve,
		clock:    time.Now,
		sessions: map[string]*Session{},
		defaults: map[string]*Session{},
		stop:     make(chan struct{}),
	}
}

// SetClock replaces the time source (tests). Call before sessions are used.
func (m *Manager) SetClock(f func() time.Time) {
	m.mu.Lock()
	m.clock = f
	m.mu.Unlock()
}

func (m *Manager) now() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.clock()
}

// OnClose registers a hook that runs for every closed session (job
// cancellation, remote cleanup) before its local store is removed.
func (m *Manager) OnClose(f func(*Session)) {
	m.mu.Lock()
	m.hooks = append(m.hooks, f)
	m.mu.Unlock()
}

// Open creates a new session on host.
func (m *Manager) Open(host string, o Opts) (*Session, error) {
	return m.open(host, o, false)
}

func (m *Manager) open(host string, o Opts, isDefault bool) (*Session, error) {
	h, ok := m.cfg.Host(host)
	if !ok {
		return nil, core.Errf(core.ErrNotFound, "unknown host %q", host)
	}
	mode := o.Mode
	if mode == "" {
		mode = h.Mode
	}
	if mode == "" {
		mode = m.cfg.Defaults.Mode
	}
	if mode == "" {
		mode = core.ModeStandard
	}
	if o.Mode == "" {
		// Config-provided defaults never exceed the ceiling.
		if rank(mode) > rank(m.ceiling(h)) {
			mode = m.ceiling(h)
		}
	} else if err := m.checkMode(host, h, mode); err != nil {
		return nil, err
	}
	if err := checkEnv(o.Env); err != nil {
		return nil, err
	}
	target, err := m.resolve(host)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	id := m.newIDLocked()
	m.next++
	seq := m.next
	now := m.clock()
	clock := m.clock
	m.mu.Unlock()

	st, err := m.store.Session(id)
	if err != nil {
		return nil, core.Errf(core.ErrInternal, "session store: %v", err)
	}
	s := newSession(id, host, target, mode, st, now, clock)
	s.seq = seq
	s.Default = isDefault
	s.cwd = o.Cwd
	s.MergeEnv(o.Env)

	m.mu.Lock()
	m.sessions[id] = s
	if isDefault {
		m.defaults[host] = s
	}
	m.mu.Unlock()
	return s, nil
}

// Get returns a session by id.
func (m *Manager) Get(id string) (*Session, error) {
	m.mu.Lock()
	s, ok := m.sessions[id]
	m.mu.Unlock()
	if !ok {
		return nil, core.Errf(core.ErrNotFound, "session %s not found (closed or expired)", id)
	}
	return s, nil
}

// Default returns the implicit session of host, creating it on first use.
func (m *Manager) Default(host string) (*Session, error) {
	m.mu.Lock()
	s, ok := m.defaults[host]
	m.mu.Unlock()
	if ok {
		return s, nil
	}
	s, err := m.open(host, Opts{}, true)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Lost a creation race: keep the first and drop the spare.
	if cur := m.defaults[host]; cur != s && cur != nil {
		delete(m.sessions, s.ID)
		go func() { _ = m.store.RemoveSession(s.ID) }()
		return cur, nil
	}
	return s, nil
}

// List returns snapshots of all sessions in creation order.
func (m *Manager) List() []Info {
	m.mu.Lock()
	all := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.mu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].seq < all[j].seq })
	out := make([]Info, len(all))
	for i, s := range all {
		out[i] = s.Info()
	}
	return out
}

// idAlphabet is lowercase base32 without ambiguous characters.
const (
	idAlphabet = "abcdefghijklmnopqrstuvwxyz234567"
	idLen      = 6
)

// newIDLocked returns a fresh session id: "s" plus idLen random characters.
// Ids must be unique across processes sharing a storage or remote /tmp, so a
// per-process counter is not enough. m.mu must be held.
func (m *Manager) newIDLocked() string {
	for {
		var b [idLen]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic("session: crypto/rand: " + err.Error())
		}
		id := make([]byte, 1+idLen)
		id[0] = 's'
		for i, r := range b {
			id[1+i] = idAlphabet[int(r)%len(idAlphabet)]
		}
		if _, taken := m.sessions[string(id)]; !taken {
			return string(id)
		}
	}
}

// Close ends a session: hooks run, then its local output directory is
// removed.
func (m *Manager) Close(id string) error {
	m.mu.Lock()
	s, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return core.Errf(core.ErrNotFound, "session %s not found", id)
	}
	delete(m.sessions, id)
	if m.defaults[s.Host] == s {
		delete(m.defaults, s.Host)
	}
	hooks := append([]func(*Session){}, m.hooks...)
	m.mu.Unlock()
	for _, h := range hooks {
		h(s)
	}
	return m.store.RemoveSession(id)
}

// Set changes mode, cwd and env of a session, enforcing the host ceiling.
func (m *Manager) Set(id string, o Opts) (*Session, error) {
	s, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if o.Mode != "" {
		h, _ := m.cfg.Host(s.Host)
		if err := m.checkMode(s.Host, h, o.Mode); err != nil {
			return nil, err
		}
	}
	if err := checkEnv(o.Env); err != nil {
		return nil, err
	}
	if o.Mode != "" {
		s.setMode(o.Mode)
	}
	if o.Cwd != "" {
		s.SetCwd(o.Cwd)
	}
	s.MergeEnv(o.Env)
	s.Touch()
	return s, nil
}

func checkEnv(env map[string]string) error {
	for k := range env {
		if !ValidEnvKey(k) {
			return core.Errf(core.ErrBadRequest, "invalid env name %q", k)
		}
	}
	return nil
}

func rank(mode string) int {
	switch mode {
	case core.ModeReadonly:
		return 0
	case core.ModeFull:
		return 2
	}
	return 1
}

// ceiling is the highest mode an agent may select on h: max_mode, else full
// only when the config itself makes full the host's mode, else standard.
func (m *Manager) ceiling(h config.Host) string {
	if h.MaxMode != "" {
		return h.MaxMode
	}
	mode := h.Mode
	if mode == "" {
		mode = m.cfg.Defaults.Mode
	}
	if mode == core.ModeFull {
		return core.ModeFull
	}
	return core.ModeStandard
}

func (m *Manager) checkMode(host string, h config.Host, mode string) error {
	switch mode {
	case core.ModeReadonly, core.ModeStandard, core.ModeFull:
	default:
		return core.Errf(core.ErrBadRequest, "invalid mode %q (standard | readonly)", mode)
	}
	if c := m.ceiling(h); rank(mode) > rank(c) {
		return core.Errf(core.ErrForbidden, "mode %s is not allowed on host %s (max_mode: %s)", mode, host, c)
	}
	return nil
}

// Reap closes sessions idle for longer than the configured TTL and returns
// their ids. Busy sessions are skipped.
func (m *Manager) Reap() []string {
	ttl := m.cfg.Defaults.IdleTTL.D()
	if ttl <= 0 {
		return nil
	}
	now := m.now()
	m.mu.Lock()
	var stale []string
	for id, s := range m.sessions {
		if !s.isBusy() && now.Sub(s.LastUsed()) > ttl {
			stale = append(stale, id)
		}
	}
	m.mu.Unlock()
	sort.Strings(stale)
	for _, id := range stale {
		_ = m.Close(id)
	}
	return stale
}

// StartReaper runs Reap every interval until Shutdown.
func (m *Manager) StartReaper(interval time.Duration) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				m.Reap()
			case <-m.stop:
				return
			}
		}
	}()
}

// Shutdown stops the reaper and closes every session.
func (m *Manager) Shutdown() error {
	m.stopOnce.Do(func() { close(m.stop) })
	m.wg.Wait()
	m.mu.Lock()
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	var first error
	for _, id := range ids {
		if err := m.Close(id); err != nil && first == nil {
			first = fmt.Errorf("close %s: %w", id, err)
		}
	}
	return first
}
