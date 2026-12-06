// Package sshpool manages SSH connections to remote hosts: one shared
// connection per (user, address) with a channel semaphore, extra connections
// when channels run out, keepalive, and transparent reconnect.
package sshpool

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

var (
	// ErrClosed is returned after Pool.Close.
	ErrClosed = errors.New("sshpool: pool is closed")
	// ErrConnectionLost is returned for commands that were running when their
	// SSH connection broke. The command may or may not have completed remotely.
	ErrConnectionLost = errors.New("ssh connection lost while the command was running")
)

// Options configures a Pool. Zero values select the defaults noted below.
type Options struct {
	KeepAlive          time.Duration // keepalive@openssh.com interval; default 15s, negative disables
	ConnectTimeout     time.Duration // TCP connect + SSH handshake; default 10s
	MaxConnsPerHost    int           // default 3
	MaxChannelsPerConn int           // default 8 (sshd MaxSessions is 10)
	KillGrace          time.Duration // SIGTERM -> SIGKILL delay on cancel; default 2s
	DialAttempts       int           // connection attempts per acquire; default 3
	RetryBackoff       time.Duration // first retry delay (doubles); default 200ms

	// Dial overrides how raw TCP connections are made (tests, proxies).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (o *Options) fill() {
	if o.KeepAlive == 0 {
		o.KeepAlive = 15 * time.Second
	}
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = 10 * time.Second
	}
	if o.MaxConnsPerHost <= 0 {
		o.MaxConnsPerHost = 3
	}
	if o.MaxChannelsPerConn <= 0 {
		o.MaxChannelsPerConn = 8
	}
	if o.KillGrace <= 0 {
		o.KillGrace = 2 * time.Second
	}
	if o.DialAttempts <= 0 {
		o.DialAttempts = 3
	}
	if o.RetryBackoff <= 0 {
		o.RetryBackoff = 200 * time.Millisecond
	}
}

// ConnStats is a per-host snapshot.
type ConnStats struct {
	Alias        string
	Addr         string
	User         string
	Conns        int // live connections
	OpenChannels int // channels in use across live connections (incl. cached SFTP)
	Reconnects   int // times a lost connection was replaced
}

// Pool is safe for concurrent use.
type Pool struct {
	o      Options
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	closed bool
	hosts  map[string]*host
}

type host struct {
	alias, addr, user string
	conns             []*conn
	dialing           int
	lostConn          bool // a connection died and has not been replaced yet
	reconnects        int
	changed           chan struct{} // closed and replaced whenever slots/conns change
}

func (h *host) wake() {
	close(h.changed)
	h.changed = make(chan struct{})
}

type conn struct {
	h      *host
	client *ssh.Client
	jumps  []*ssh.Client // closed after client

	// guarded by Pool.mu
	inUse int
	cap   int
	dead  bool
	cause error

	deadCh chan struct{}

	sftpMu sync.Mutex   // serialises creation
	sftp   *sftp.Client // guarded by Pool.mu
}

func (c *conn) closeClients() {
	_ = c.client.Close()
	for _, j := range c.jumps {
		_ = j.Close()
	}
}

// New creates an empty pool; connections are made lazily.
func New(o Options) *Pool {
	o.fill()
	ctx, cancel := context.WithCancel(context.Background())
	return &Pool{o: o, ctx: ctx, cancel: cancel, hosts: map[string]*host{}}
}

func hostKey(t *Target) string { return t.User + "@" + t.Addr }

func (p *Pool) hostLocked(t *Target) *host {
	k := hostKey(t)
	h := p.hosts[k]
	if h == nil {
		h = &host{alias: t.Alias, addr: t.Addr, user: t.User, changed: make(chan struct{})}
		p.hosts[k] = h
	}
	if h.alias == "" {
		h.alias = t.Alias
	}
	return h
}

func targetName(t *Target) string {
	if t.Alias != "" {
		return t.Alias
	}
	return t.Addr
}

// acquire reserves one channel slot on a live connection to t, dialing or
// waiting as needed. reconnected reports that a lost connection was replaced
// by this call.
func (p *Pool) acquire(ctx context.Context, t *Target) (c *conn, reconnected bool, err error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, false, ErrClosed
		}
		h := p.hostLocked(t)
		for _, c := range h.conns {
			if c.inUse < c.cap {
				c.inUse++
				p.mu.Unlock()
				return c, false, nil
			}
		}
		// Open another connection only when every live one is full and no
		// dial is already in flight (parallel first calls share one dial).
		if h.dialing == 0 && len(h.conns) < p.o.MaxConnsPerHost {
			h.dialing++
			p.mu.Unlock()
			nc, derr := p.dialWithRetry(ctx, t)
			p.mu.Lock()
			h.dialing--
			if derr == nil && p.closed {
				nc.closeClients()
				derr = ErrClosed
			}
			if derr != nil {
				h.wake()
				p.mu.Unlock()
				return nil, false, derr
			}
			nc.h = h
			nc.inUse = 1
			reconnected = h.lostConn
			if reconnected {
				h.reconnects++
				h.lostConn = false
			}
			h.conns = append(h.conns, nc)
			p.startConn(nc)
			h.wake()
			p.mu.Unlock()
			return nc, reconnected, nil
		}
		changed := h.changed
		p.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, false, fmt.Errorf("waiting for a free SSH channel to %s: %w", targetName(t), ctx.Err())
		}
	}
}

// Stats returns a snapshot per known host, sorted by address.
func (p *Pool) Stats() []ConnStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]ConnStats, 0, len(p.hosts))
	for _, h := range p.hosts {
		s := ConnStats{Alias: h.alias, Addr: h.addr, User: h.user, Conns: len(h.conns), Reconnects: h.reconnects}
		for _, c := range h.conns {
			s.OpenChannels += c.inUse
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr+out[i].User < out[j].Addr+out[j].User })
	return out
}

// Close closes every connection and waits for the pool's goroutines. Running
// commands fail with a connection error. It is safe to call more than once.
func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.wg.Wait()
		return nil
	}
	p.closed = true
	p.cancel()
	var all []*conn
	for _, h := range p.hosts {
		all = append(all, h.conns...)
		h.wake()
	}
	p.mu.Unlock()
	for _, c := range all {
		c.closeClients()
	}
	p.wg.Wait()
	return nil
}
