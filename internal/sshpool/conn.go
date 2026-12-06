package sshpool

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

// startConn launches the per-connection goroutines. Must hold p.mu.
func (p *Pool) startConn(c *conn) {
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		err := c.client.Wait()
		if err == nil {
			err = errors.New("connection closed")
		}
		p.markDead(c, err)
	}()
	go p.keepalive(c)
}

func (p *Pool) keepalive(c *conn) {
	defer p.wg.Done()
	if p.o.KeepAlive <= 0 {
		return
	}
	tk := time.NewTicker(p.o.KeepAlive)
	defer tk.Stop()
	for {
		select {
		case <-c.deadCh:
			return
		case <-p.ctx.Done():
			return
		case <-tk.C:
		}
		res := make(chan error, 1)
		go func() {
			_, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil)
			res <- err
		}()
		timer := time.NewTimer(p.o.KeepAlive)
		select {
		case err := <-res:
			timer.Stop()
			if err != nil {
				p.markDead(c, fmt.Errorf("keepalive failed: %w", err))
				return
			}
		case <-timer.C:
			p.markDead(c, errors.New("keepalive timed out"))
			<-res //nolint:errcheck // only waits for the request goroutine; its error is irrelevant here
			return
		case <-c.deadCh:
			timer.Stop()
			<-res //nolint:errcheck // see above
			return
		case <-p.ctx.Done():
			timer.Stop()
			<-res //nolint:errcheck // see above
			return
		}
	}
}

// markDead removes c from its host and closes it. It is idempotent.
func (p *Pool) markDead(c *conn, cause error) {
	p.mu.Lock()
	if c.dead {
		p.mu.Unlock()
		return
	}
	c.dead, c.cause = true, cause
	close(c.deadCh)
	h := c.h
	for i, x := range h.conns {
		if x == c {
			h.conns = append(h.conns[:i], h.conns[i+1:]...)
			break
		}
	}
	if !p.closed {
		h.lostConn = true
	}
	h.wake()
	p.mu.Unlock()
	c.closeClients()
}

func (p *Pool) release(c *conn) {
	p.mu.Lock()
	c.inUse--
	c.h.wake()
	p.mu.Unlock()
}

// markSaturated records that the server refused a channel on c although we
// believed there was room: the real limit is the number of channels in use
// by others. Call it after releasing the refused slot.
func (p *Pool) markSaturated(c *conn) {
	p.mu.Lock()
	if limit := c.inUse; limit < c.cap {
		c.cap = max(limit, 1)
	}
	c.h.wake()
	p.mu.Unlock()
}

func (c *conn) isDead() bool {
	select {
	case <-c.deadCh:
		return true
	default:
		return false
	}
}

// waitDead reports whether c is (or soon becomes) dead; used to distinguish a
// broken connection from an ordinary command failure.
func (c *conn) waitDead(d time.Duration) bool {
	select {
	case <-c.deadCh:
		return true
	case <-time.After(d):
		return false
	}
}

func isResourceShortage(err error) bool {
	var oce *ssh.OpenChannelError
	return errors.As(err, &oce) && oce.Reason == ssh.ResourceShortage
}

// openSession opens a session channel, giving up early when ctx ends.
func openSession(ctx context.Context, c *conn) (*ssh.Session, error) {
	type result struct {
		s   *ssh.Session
		err error
	}
	ch := make(chan result, 1)
	go func() {
		s, err := c.client.NewSession()
		ch <- result{s, err}
	}()
	select {
	case r := <-ch:
		return r.s, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.s != nil {
				_ = r.s.Close()
			}
		}()
		return nil, ctx.Err()
	}
}
