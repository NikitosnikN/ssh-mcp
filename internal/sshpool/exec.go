package sshpool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"
)

const maxOpenAttempts = 6

// ExecRequest describes one remote command.
type ExecRequest struct {
	Cmd    string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// ExecResult describes how a command ended.
type ExecResult struct {
	Exit        int    // remote exit status; -1 if unknown (cancelled, killed by signal, connection lost)
	Signal      string // remote signal name (e.g. "KILL") if the command was killed by one
	Reconnected bool   // a lost connection was re-established for this call
	Duration    time.Duration
}

// Exec runs r.Cmd on a pooled connection to t, dialing lazily, and streams
// its output into r.Stdout/r.Stderr until the command ends.
//
// A non-zero exit status is not an error.
// When ctx ends first, the command receives SIGTERM, then SIGKILL after
// Options.KillGrace, the channel is closed and the error wraps ctx.Err(). If
// the connection breaks mid-command the error wraps ErrConnectionLost.
func (p *Pool) Exec(ctx context.Context, t *Target, r ExecRequest) (ExecResult, error) {
	res := &ExecResult{Exit: -1}
	err := p.exec(ctx, t, r, res)
	return *res, err
}

func (p *Pool) exec(ctx context.Context, t *Target, r ExecRequest, res *ExecResult) error {
	start := time.Now()
	defer func() { res.Duration = time.Since(start) }()

	var openErr error
	for attempt := 0; attempt < maxOpenAttempts; attempt++ {
		c, reconnected, err := p.acquire(ctx, t)
		if reconnected {
			res.Reconnected = true
		}
		if err != nil {
			return err
		}
		sess, err := openSession(ctx, c)
		if err != nil {
			p.release(c)
			if ctx.Err() != nil {
				return fmt.Errorf("opening SSH channel to %s: %w", targetName(t), ctx.Err())
			}
			openErr = err
			if isResourceShortage(err) {
				p.markSaturated(c)
				continue
			}
			p.markDead(c, err) // transport-level failure: redial on the next attempt
			continue
		}
		err = p.runSession(ctx, c, sess, t, r, res)
		p.release(c)
		return err
	}
	return fmt.Errorf("opening SSH channel to %s failed after %d attempts: %w", targetName(t), maxOpenAttempts, openErr)
}

func (p *Pool) runSession(ctx context.Context, c *conn, sess *ssh.Session, t *Target, r ExecRequest, res *ExecResult) error {
	defer sess.Close()
	sess.Stdin, sess.Stdout, sess.Stderr = r.Stdin, r.Stdout, r.Stderr
	if err := sess.Start(r.Cmd); err != nil {
		if c.waitDead(100 * time.Millisecond) {
			return fmt.Errorf("%w (%s): %v", ErrConnectionLost, targetName(t), err)
		}
		return fmt.Errorf("starting command on %s: %w", targetName(t), err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()

	select {
	case err := <-done:
		return p.finish(c, t, res, err)
	case <-ctx.Done():
	}

	// Cancelled: TERM, grace, KILL, close.
	_ = sess.Signal(ssh.SIGTERM)
	grace := time.NewTimer(p.o.KillGrace)
	defer grace.Stop()
	var werr error
	select {
	case werr = <-done:
	case <-grace.C:
		_ = sess.Signal(ssh.SIGKILL)
		last := time.NewTimer(time.Second)
		defer last.Stop()
		select {
		case werr = <-done:
		case <-last.C:
			_ = sess.Close()
			// A blocked stdin reader can keep Wait from returning; abandon it.
			select {
			case werr = <-done:
			case <-time.After(time.Second):
			}
		}
	}
	var ee *ssh.ExitError
	if errors.As(werr, &ee) {
		res.Signal = ee.Signal()
	}
	res.Exit = -1
	return fmt.Errorf("command on %s cancelled: %w", targetName(t), ctx.Err())
}

func (p *Pool) finish(c *conn, t *Target, res *ExecResult, err error) error {
	if err == nil {
		res.Exit = 0
		return nil
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		res.Exit = ee.ExitStatus()
		res.Signal = ee.Signal()
		return nil
	}
	if c.waitDead(300 * time.Millisecond) {
		return fmt.Errorf("%w (%s): %v", ErrConnectionLost, targetName(t), err)
	}
	var em *ssh.ExitMissingError
	if errors.As(err, &em) {
		return fmt.Errorf("command on %s ended without an exit status: %w", targetName(t), err)
	}
	return fmt.Errorf("command on %s: %w", targetName(t), err)
}
