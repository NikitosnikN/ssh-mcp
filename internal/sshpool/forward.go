package sshpool

import (
	"context"
	"errors"
	"fmt"
	"net"

	"golang.org/x/crypto/ssh"
)

// live returns a live connection to t without reserving a channel slot:
// port-forwarding channels are not limited by sshd's MaxSessions, so they
// must not wait for (or consume) the slots that commands use. A connection
// is dialed when there is none.
func (p *Pool) live(ctx context.Context, t *Target) (*conn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, ErrClosed
	}
	h := p.hostLocked(t)
	for _, c := range h.conns {
		if !c.dead {
			p.mu.Unlock()
			return c, nil
		}
	}
	p.mu.Unlock()
	c, _, err := p.acquire(ctx, t)
	if err != nil {
		return nil, err
	}
	p.release(c)
	return c, nil
}

// Watch makes sure a connection to t is up and returns a channel that is
// closed when that connection dies. Supervisors of long-lived tunnels use it
// to notice a lost connection and reconnect.
func (p *Pool) Watch(ctx context.Context, t *Target) (<-chan struct{}, error) {
	c, err := p.live(ctx, t)
	if err != nil {
		return nil, err
	}
	return c.deadCh, nil
}

// Dial opens a TCP connection to addr as seen from the host t (an SSH
// direct-tcpip channel, like ssh -L). A refused target is an ordinary error;
// a broken SSH connection is replaced once.
func (p *Pool) Dial(ctx context.Context, t *Target, addr string) (net.Conn, error) {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		c, err := p.live(ctx, t)
		if err != nil {
			return nil, err
		}
		nc, err := c.client.DialContext(ctx, "tcp", addr)
		if err == nil {
			return nc, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var oce *ssh.OpenChannelError
		if errors.As(err, &oce) {
			return nil, fmt.Errorf("%s: %s", addr, oce.Message)
		}
		last = err
		p.markDead(c, err)
	}
	return nil, fmt.Errorf("dial %s via %s: %w", addr, targetName(t), last)
}

// Listen asks the host t to listen on addr and forward accepted connections
// back over SSH (tcpip-forward, like ssh -R). The listener stops working when
// the connection it was registered on dies: Accept then returns an error and
// the caller is expected to Listen again.
func (p *Pool) Listen(ctx context.Context, t *Target, addr string) (net.Listener, error) {
	c, err := p.live(ctx, t)
	if err != nil {
		return nil, err
	}
	type result struct {
		l   net.Listener
		err error
	}
	ch := make(chan result, 1)
	go func() {
		l, err := c.client.Listen("tcp", addr)
		ch <- result{l, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("remote listen on %s: %w", addr, r.err)
		}
		return r.l, nil
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.l != nil {
				_ = r.l.Close()
			}
		}()
		return nil, ctx.Err()
	}
}
