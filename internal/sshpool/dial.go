package sshpool

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const maxJumpDepth = 8

// dialTarget opens an SSH client to t, through its jump hosts if any. The
// returned jumps must be closed after the client.
func (p *Pool) dialTarget(ctx context.Context, t *Target) (*ssh.Client, []*ssh.Client, error) {
	return p.dialDepth(ctx, t, 0)
}

func (p *Pool) dialDepth(ctx context.Context, t *Target, depth int) (*ssh.Client, []*ssh.Client, error) {
	if depth > maxJumpDepth {
		return nil, nil, errors.New("too many chained jump hosts")
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, p.o.ConnectTimeout)
	defer cancel()

	var (
		nc    net.Conn
		jumps []*ssh.Client
		err   error
	)
	if t.Jump != nil {
		var jc *ssh.Client
		var more []*ssh.Client
		// A jump hop gets its own connect timeout; do not share ours.
		jc, more, err = p.dialDepth(parent, t.Jump, depth+1)
		if err != nil {
			return nil, nil, fmt.Errorf("jump host %s: %w", targetName(t.Jump), err)
		}
		jumps = append([]*ssh.Client{jc}, more...)
		nc, err = dialVia(ctx, jc, t.Addr)
	} else if p.o.Dial != nil {
		nc, err = p.o.Dial(ctx, "tcp", t.Addr)
	} else {
		var d net.Dialer
		nc, err = d.DialContext(ctx, "tcp", t.Addr)
	}
	if err != nil {
		closeAll(nil, jumps)
		return nil, nil, fmt.Errorf("connecting to %s: %w", targetName(t), err)
	}

	cfg := &ssh.ClientConfig{
		User:            t.User,
		Auth:            t.Auth,
		HostKeyCallback: t.HostKeyCallback,
	}
	if cfg.HostKeyCallback == nil {
		cfg.HostKeyCallback = func(string, net.Addr, ssh.PublicKey) error {
			return errors.New("no host key verification configured")
		}
	}
	type result struct {
		c   ssh.Conn
		ch  <-chan ssh.NewChannel
		rq  <-chan *ssh.Request
		err error
	}
	rc := make(chan result, 1)
	go func() {
		c, ch, rq, err := ssh.NewClientConn(nc, t.Addr, cfg)
		rc <- result{c, ch, rq, err}
	}()
	select {
	case r := <-rc:
		if r.err != nil {
			_ = nc.Close()
			closeAll(nil, jumps)
			return nil, nil, fmt.Errorf("ssh handshake with %s: %w%s", targetName(t), r.err, noteSuffix(t, r.err))
		}
		return ssh.NewClient(r.c, r.ch, r.rq), jumps, nil
	case <-ctx.Done():
		_ = nc.Close()
		closeAll(nil, jumps)
		<-rc
		return nil, nil, fmt.Errorf("ssh handshake with %s: %w", targetName(t), ctx.Err())
	}
}

func noteSuffix(t *Target, err error) string {
	if t.AuthNote != "" && strings.Contains(err.Error(), "unable to authenticate") {
		return " (" + t.AuthNote + ")"
	}
	return ""
}

func closeAll(c *ssh.Client, jumps []*ssh.Client) {
	if c != nil {
		_ = c.Close()
	}
	for _, j := range jumps {
		_ = j.Close()
	}
}

// dialVia opens a direct-tcpip channel through jc.
func dialVia(ctx context.Context, jc *ssh.Client, addr string) (net.Conn, error) {
	type result struct {
		c   net.Conn
		err error
	}
	rc := make(chan result, 1)
	go func() {
		c, err := jc.Dial("tcp", addr)
		rc <- result{c, err}
	}()
	select {
	case r := <-rc:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-rc; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// permanent reports whether retrying the connection cannot help.
func permanent(err error) bool {
	var hk *HostKeyError
	if errors.As(err, &hk) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "unable to authenticate") || strings.Contains(s, "no host key verification")
}

// dialWithRetry makes a new pooled connection, retrying transient failures
// with exponential backoff.
func (p *Pool) dialWithRetry(ctx context.Context, t *Target) (*conn, error) {
	backoff := p.o.RetryBackoff
	var err error
	for attempt := 1; attempt <= p.o.DialAttempts; attempt++ {
		var cl *ssh.Client
		var jumps []*ssh.Client
		cl, jumps, err = p.dialTarget(ctx, t)
		if err == nil {
			return &conn{client: cl, jumps: jumps, cap: p.o.MaxChannelsPerConn, deadCh: make(chan struct{})}, nil
		}
		if permanent(err) || ctx.Err() != nil || attempt == p.o.DialAttempts {
			break
		}
		select {
		case <-time.After(backoff):
			backoff *= 2
		case <-ctx.Done():
			return nil, err
		}
	}
	return nil, err
}
