// Package forward runs long-lived TCP port forwards over SSH: local
// forwards (ssh -L: a local listener whose connections are dialed from the
// host) and remote forwards (ssh -R: a listener on the host whose
// connections are dialed locally). A supervisor per forward keeps the SSH
// side up and reconnects with backoff when the connection is lost; the state
// and traffic counters are kept for status listings.
package forward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Kinds of forwards.
const (
	Local  = "local"  // listen locally, dial on the host (ssh -L)
	Remote = "remote" // listen on the host, dial locally (ssh -R)
)

// States of a forward.
const (
	StateUp           = "up"
	StateReconnecting = "reconnecting"
	StateFailed       = "failed" // a permanent error; nothing is retried
	StateClosed       = "closed"
)

// ErrNotFound is returned for unknown (or foreign) forward ids.
var ErrNotFound = errors.New("forward not found")

// Tunnel is how a forward reaches its host; the engine binds it to the SSH
// pool and the host's target.
type Tunnel interface {
	// Watch makes sure the SSH connection is up; the channel is closed when
	// it dies.
	Watch(ctx context.Context) (<-chan struct{}, error)
	// Dial connects to addr as seen from the host (local forwards).
	Dial(ctx context.Context, addr string) (net.Conn, error)
	// Listen listens on addr on the host (remote forwards).
	Listen(ctx context.Context, addr string) (net.Listener, error)
}

// Spec describes a forward to open.
type Spec struct {
	Namespace string
	Host      string
	Name      string // optional label (config preset name)
	Kind      string // Local | Remote
	// Bind is the listening address: local for Local, on the host for Remote.
	Bind string
	// Fallback lets a Local forward listen on a random port of the same
	// interface when Bind's port is taken.
	Fallback bool
	// Target is the address connections are dialed to: on the host for
	// Local, locally for Remote.
	Target string
	// Probe dials Target once after opening a Local forward and reports
	// whether it answers.
	Probe bool
	// Retry keeps the forward when the first connection attempt fails: it
	// starts out reconnecting instead (forwards opened at server start).
	Retry  bool
	Tunnel Tunnel
	// Permanent reports errors that retrying cannot fix (a changed host key):
	// the forward then fails instead of reconnecting.
	Permanent func(error) bool
	// OnState is called after every state change (for auditing).
	OnState func(Info)
}

// Info is a snapshot of a forward.
type Info struct {
	ID        string    `json:"id"`
	Name      string    `json:"name,omitempty"`
	Namespace string    `json:"-"`
	Host      string    `json:"host"`
	Kind      string    `json:"kind"`
	Bind      string    `json:"bind"` // actual listening address
	Target    string    `json:"target"`
	State     string    `json:"state"`
	Error     string    `json:"error,omitempty"` // why the SSH side is not up
	Opened    time.Time `json:"opened"`
	Since     time.Time `json:"since"` // when State was entered
	Attempt   int       `json:"attempt,omitempty"`
	NextRetry time.Time `json:"next_retry,omitzero"`
	// Reconnects counts SSH connections re-established after a loss.
	Reconnects int       `json:"reconnects"`
	Active     int64     `json:"active"`
	Total      int64     `json:"total"`
	Failed     int64     `json:"failed"` // connections that could not be dialed
	LastErr    string    `json:"last_conn_error,omitempty"`
	LastErrAt  time.Time `json:"last_conn_error_at,omitzero"`
	Sent       int64     `json:"sent"` // bytes from the connecting client to the target
	Received   int64     `json:"received"`
	Probe      string    `json:"probe,omitempty"` // result of Spec.Probe
}

// Manager owns all forwards of a server. It is safe for concurrent use.
type Manager struct {
	// MinBackoff and MaxBackoff bound the reconnect delay (defaults 1s, 30s).
	MinBackoff, MaxBackoff time.Duration
	// DialTimeout bounds one connection's dial (default 15s).
	DialTimeout time.Duration
	// ListenLocal and DialLocal override the local network (tests).
	ListenLocal func(addr string) (net.Listener, error)
	DialLocal   func(ctx context.Context, addr string) (net.Conn, error)
	Now         func() time.Time

	once   sync.Once
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	seq    int
	fwds   map[string]*Forward
	closed bool
}

func (m *Manager) init() {
	m.once.Do(func() {
		m.ctx, m.cancel = context.WithCancel(context.Background())
		m.fwds = map[string]*Forward{}
		if m.MinBackoff <= 0 {
			m.MinBackoff = time.Second
		}
		if m.MaxBackoff < m.MinBackoff {
			m.MaxBackoff = max(30*time.Second, m.MinBackoff)
		}
		if m.DialTimeout <= 0 {
			m.DialTimeout = 15 * time.Second
		}
		if m.ListenLocal == nil {
			m.ListenLocal = func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
		}
		if m.DialLocal == nil {
			m.DialLocal = func(ctx context.Context, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", addr)
			}
		}
		if m.Now == nil {
			m.Now = time.Now
		}
	})
}

// Forward is one running forward.
type Forward struct {
	m    *Manager
	spec Spec
	id   string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	active, total, failed, sent, recv atomic.Int64

	mu    sync.Mutex
	info  Info // guarded fields: State, Error, Since, Attempt, NextRetry, Reconnects, Bind, LastErr*, Probe
	ln    net.Listener
	conns map[net.Conn]struct{}
}

// Open starts a forward and waits for its first connection attempt: a
// forward that cannot listen or reach its host at all is not kept. Later
// losses are retried until the forward is closed.
func (m *Manager) Open(ctx context.Context, s Spec) (Info, error) {
	m.init()
	if s.Kind != Local && s.Kind != Remote {
		return Info{}, fmt.Errorf("invalid forward kind %q", s.Kind)
	}
	if s.Tunnel == nil {
		return Info{}, errors.New("forward: no tunnel")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return Info{}, errors.New("forward manager is closed")
	}
	m.seq++
	id := "f" + strconv.Itoa(m.seq)
	m.mu.Unlock()

	f := &Forward{m: m, spec: s, id: id, conns: map[net.Conn]struct{}{}}
	f.ctx, f.cancel = context.WithCancel(m.ctx)
	now := m.Now()
	f.info = Info{ID: id, Name: s.Name, Namespace: s.Namespace, Host: s.Host, Kind: s.Kind,
		Bind: s.Bind, Target: s.Target, State: StateReconnecting, Opened: now, Since: now}

	if s.Kind == Local {
		ln, err := f.listenLocal()
		if err != nil {
			f.cancel()
			return Info{}, err
		}
		f.ln = ln
		f.info.Bind = ln.Addr().String()
	}

	ready := make(chan error, 1)
	f.wg.Add(1)
	if s.Kind == Local {
		go f.superviseLocal(ready)
	} else {
		go f.superviseRemote(ready)
	}
	var err error
	select {
	case err = <-ready:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		f.stop()
		return Info{}, err
	}
	if s.Kind == Local {
		f.wg.Add(1)
		go f.acceptLocal()
		if s.Probe {
			f.probe(ctx)
		}
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		f.stop()
		return Info{}, errors.New("forward manager is closed")
	}
	m.fwds[id] = f
	m.wg.Add(1)
	m.mu.Unlock()
	go func() { defer m.wg.Done(); f.wg.Wait() }()
	return f.Info(), nil
}

// listenLocal binds the local listener, falling back to a random port of the
// same interface when allowed.
func (f *Forward) listenLocal() (net.Listener, error) {
	ln, err := f.m.ListenLocal(f.spec.Bind)
	if err == nil || !f.spec.Fallback {
		if err != nil {
			return nil, fmt.Errorf("listen on %s: %w", f.spec.Bind, err)
		}
		return ln, nil
	}
	host, _, serr := net.SplitHostPort(f.spec.Bind)
	if serr != nil {
		return nil, fmt.Errorf("listen on %s: %w", f.spec.Bind, err)
	}
	ln, err2 := f.m.ListenLocal(net.JoinHostPort(host, "0"))
	if err2 != nil {
		return nil, fmt.Errorf("listen on %s: %w", f.spec.Bind, err)
	}
	return ln, nil
}

// probe dials the target once (local forwards).
func (f *Forward) probe(ctx context.Context) {
	pctx, cancel := context.WithTimeout(ctx, f.m.DialTimeout)
	defer cancel()
	c, err := f.spec.Tunnel.Dial(pctx, f.spec.Target)
	res := "target ok"
	if err != nil {
		res = "target unreachable: " + err.Error()
	} else {
		_ = c.Close()
	}
	f.mu.Lock()
	f.info.Probe = res
	f.mu.Unlock()
}

// ID returns the forward id.
func (f *Forward) ID() string { return f.id }

// Info returns a snapshot.
func (f *Forward) Info() Info {
	f.mu.Lock()
	in := f.info
	f.mu.Unlock()
	in.Active, in.Total, in.Failed = f.active.Load(), f.total.Load(), f.failed.Load()
	in.Sent, in.Received = f.sent.Load(), f.recv.Load()
	return in
}

// setState records a state change and notifies Spec.OnState.
func (f *Forward) setState(state, errText string, attempt int, next time.Time) {
	f.mu.Lock()
	changed := f.info.State != state || f.info.Error != errText
	if f.info.State != state {
		f.info.Since = f.m.Now()
	}
	f.info.State, f.info.Error, f.info.Attempt, f.info.NextRetry = state, errText, attempt, next
	f.mu.Unlock()
	if changed && f.spec.OnState != nil {
		f.spec.OnState(f.Info())
	}
}

// stop cancels the forward, closes its listener and connections and waits
// for its goroutines.
func (f *Forward) stop() {
	f.cancel()
	f.mu.Lock()
	ln := f.ln
	conns := make([]net.Conn, 0, len(f.conns))
	for c := range f.conns {
		conns = append(conns, c)
	}
	f.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	f.wg.Wait()
}
