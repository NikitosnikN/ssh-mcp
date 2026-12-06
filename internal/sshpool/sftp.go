package sshpool

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// SFTP returns an SFTP client for t, cached per connection. The client
// occupies one channel slot of its connection for as long as it is cached.
// Callers must not Close the client; the pool owns it. A client whose
// connection breaks is dropped and recreated on the next call.
func (p *Pool) SFTP(ctx context.Context, t *Target) (*sftp.Client, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, ErrClosed
	}
	if h := p.hosts[hostKey(t)]; h != nil {
		for _, c := range h.conns {
			if c.sftp != nil {
				p.mu.Unlock()
				return c.sftp, nil
			}
		}
	}
	p.mu.Unlock()

	for attempt := 0; attempt < maxOpenAttempts; attempt++ {
		c, _, err := p.acquire(ctx, t)
		if err != nil {
			return nil, err
		}
		cl, err := p.sftpFor(c)
		if err == nil {
			return cl, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !isResourceShortage(err) {
			return nil, fmt.Errorf("starting sftp on %s: %w", targetName(t), err)
		}
	}
	return nil, fmt.Errorf("starting sftp on %s: no free channel", targetName(t))
}

// sftpFor turns the slot already reserved on c into (or shares) its SFTP
// client. On error the slot is released.
func (p *Pool) sftpFor(c *conn) (*sftp.Client, error) {
	c.sftpMu.Lock()
	defer c.sftpMu.Unlock()
	p.mu.Lock()
	if cl := c.sftp; cl != nil {
		c.inUse-- // the cached client already holds a slot
		c.h.wake()
		p.mu.Unlock()
		return cl, nil
	}
	p.mu.Unlock()

	cl, err := sftp.NewClient(c.client)
	if err != nil {
		p.release(c)
		if isResourceShortage(err) {
			p.markSaturated(c)
		} else if !c.isDead() && !isChannelErr(err) {
			p.markDead(c, err)
		}
		return nil, err
	}
	p.mu.Lock()
	if c.dead || p.closed {
		c.inUse--
		p.mu.Unlock()
		_ = cl.Close()
		return nil, ErrConnectionLost
	}
	c.sftp = cl
	p.wg.Add(1)
	p.mu.Unlock()
	go func() {
		defer p.wg.Done()
		_ = cl.Wait() // returns when the SFTP session or connection ends
		p.mu.Lock()
		if c.sftp == cl {
			c.sftp = nil
			c.inUse--
			c.h.wake()
		}
		p.mu.Unlock()
	}()
	return cl, nil
}

func isChannelErr(err error) bool {
	var oce *ssh.OpenChannelError
	return errors.As(err, &oce) || strings.Contains(err.Error(), "subsystem request failed")
}
