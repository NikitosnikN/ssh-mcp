// Package engine wires sessions, execution, policy and output storage into
// a core.Engine.
package engine

import (
	"errors"
	"sync"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	iexec "github.com/NikitosnikN/ssh-mcp/internal/exec"
	"github.com/NikitosnikN/ssh-mcp/internal/forward"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// Engine is the core engine.
type Engine struct {
	cfg     *config.Config
	guard   Guard
	pool    *sshpool.Pool
	ownPool bool
	resolve func(alias string) (*sshpool.Target, error)
	now     func() time.Time

	store  *output.Store
	mgr    *session.Manager
	runner *iexec.Runner
	audit  *audit.Logger
	fwd    *forward.Manager

	hostMu sync.Mutex // serializes host add/rm

	mu         sync.Mutex
	owners     map[string]string // session id -> namespace (sessions opened by the engine)
	nsDefaults map[string]string // namespace+host -> implicit session id
	tokens     map[string]pendingToken
	probes     map[string]*probeEntry
	factsCache map[string]factsEntry
	logs       logStore // since_last cursors of the logs tool

	closeOnce sync.Once
	closeErr  error
}

var _ core.Engine = (*Engine)(nil)

// Option customizes New.
type Option func(*Engine)

// WithGuard installs the command policy.
func WithGuard(g Guard) Option { return func(e *Engine) { e.guard = g } }

// WithPool makes the engine use p (it is then not closed by Close).
func WithPool(p *sshpool.Pool) Option {
	return func(e *Engine) { e.pool, e.ownPool = p, false }
}

// WithResolve overrides how host aliases become SSH targets.
func WithResolve(f func(alias string) (*sshpool.Target, error)) Option {
	return func(e *Engine) { e.resolve = f }
}

// WithClock replaces the time source (confirm token expiry, facts cache).
func WithClock(f func() time.Time) Option { return func(e *Engine) { e.now = f } }

// New builds an engine from config.
func New(cfg *config.Config, opts ...Option) (*Engine, error) {
	if cfg == nil {
		cfg = config.Default()
	}
	e := &Engine{
		cfg: cfg, now: time.Now,
		owners:     map[string]string{},
		nsDefaults: map[string]string{},
		tokens:     map[string]pendingToken{},
		probes:     map[string]*probeEntry{},
		factsCache: map[string]factsEntry{},
	}
	for _, o := range opts {
		o(e)
	}
	if e.guard == nil {
		e.guard = defaultGuard{}
	}
	if e.resolve == nil {
		e.resolve = func(alias string) (*sshpool.Target, error) {
			h, _ := cfg.Host(alias)
			return sshpool.Resolve(alias, h)
		}
	}
	d := cfg.Defaults

	var err error
	if e.store, err = output.NewStore(d.Storage.Dir, int64(d.Storage.MaxSize), int64(d.Storage.InlineMax)); err != nil {
		return nil, err
	}
	if err = e.store.CleanStale(nil); err != nil {
		return nil, err
	}
	if e.audit, err = audit.Open(cfg.Audit.File); err != nil {
		return nil, err
	}
	if e.pool == nil {
		e.pool, e.ownPool = sshpool.New(sshpool.Options{
			KeepAlive:          d.KeepAlive.D(),
			ConnectTimeout:     d.ConnectTimeout.D(),
			MaxConnsPerHost:    d.MaxConnsPerHost,
			MaxChannelsPerConn: d.MaxChannelsPerConn,
		}), true
	}
	e.fwd = &forward.Manager{Now: e.now}
	e.runner = &iexec.Runner{Pool: e.pool, Store: e.store, Defaults: d}
	e.mgr = session.New(cfg, e.pool, e.store, e.resolve)
	e.mgr.OnClose(e.runner.Jobs().CloseSession)
	e.mgr.OnClose(e.forget)
	if ttl := d.IdleTTL.D(); ttl > 0 {
		e.mgr.StartReaper(min(max(ttl/4, time.Second), time.Minute))
	}
	return e, nil
}

// forget drops engine bookkeeping of a closed session.
func (e *Engine) forget(s *session.Session) {
	e.mu.Lock()
	delete(e.owners, s.ID)
	e.mu.Unlock()
	e.logs.drop(s.ID)
}

// Close stops the reaper, closes sessions (cancelling jobs) and releases the
// SSH pool and the audit log. It is safe to call more than once.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.fwd.Shutdown()
		errs := []error{e.mgr.Shutdown()}
		if e.ownPool {
			errs = append(errs, e.pool.Close())
			sshpool.CloseAgents()
		}
		errs = append(errs, e.audit.Close())
		e.closeErr = errors.Join(errs...)
	})
	return e.closeErr
}

// log writes an audit record attributed to the caller.
func (e *Engine) log(c core.Caller, r audit.Record) {
	r.Namespace, r.Client = c.Namespace, c.Client
	e.audit.Log(r)
}
