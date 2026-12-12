package forward

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"time"
)

// backoff returns the delay before reconnect attempt n (1-based).
func (m *Manager) backoff(n int) time.Duration {
	d := m.MinBackoff
	for i := 1; i < n && d < m.MaxBackoff; i++ {
		d *= 2
	}
	return min(d, m.MaxBackoff)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// supervisor carries the reconnect bookkeeping shared by both kinds.
type supervisor struct {
	f       *Forward
	ready   chan<- error
	first   bool
	lost    bool
	attempt int
}

// failed handles an unsuccessful attempt. It reports whether to try again.
func (s *supervisor) failed(err error) bool {
	f := s.f
	if f.ctx.Err() != nil {
		if s.first {
			s.ready <- f.ctx.Err()
		}
		return false
	}
	if s.first {
		if !f.spec.Retry {
			s.ready <- err
			return false
		}
		s.first = false
		s.ready <- nil // keep trying in the background
	}
	if f.spec.Permanent != nil && f.spec.Permanent(err) {
		f.mu.Lock()
		ln := f.ln
		f.mu.Unlock()
		if ln != nil {
			_ = ln.Close()
		}
		f.setState(StateFailed, err.Error(), s.attempt, time.Time{})
		return false
	}
	s.attempt++
	d := f.m.backoff(s.attempt)
	f.setState(StateReconnecting, err.Error(), s.attempt, f.m.Now().Add(d))
	return sleepCtx(f.ctx, d)
}

// up records a successful (re)connection.
func (s *supervisor) up() {
	f := s.f
	if s.lost {
		f.mu.Lock()
		f.info.Reconnects++
		f.mu.Unlock()
		s.lost = false
	}
	s.attempt = 0
	f.setState(StateUp, "", 0, time.Time{})
	if s.first {
		s.first = false
		s.ready <- nil
	}
}

// down records the loss of a working connection.
func (s *supervisor) down() {
	s.lost = true
	s.f.setState(StateReconnecting, "connection lost", 0, time.Time{})
}

// superviseLocal keeps the SSH connection of a local forward up. The local
// listener stays open while reconnecting, so clients keep their address.
func (f *Forward) superviseLocal(ready chan<- error) {
	defer f.wg.Done()
	s := &supervisor{f: f, ready: ready, first: true}
	for {
		dead, err := f.spec.Tunnel.Watch(f.ctx)
		if err == nil && f.ctx.Err() != nil {
			err = f.ctx.Err()
		}
		if err != nil {
			if !s.failed(err) {
				return
			}
			continue
		}
		s.up()
		select {
		case <-dead:
			s.down()
		case <-f.ctx.Done():
			return
		}
	}
}

// superviseRemote keeps the listener on the host registered, listening again
// (on the same port) whenever the connection carrying it is lost.
func (f *Forward) superviseRemote(ready chan<- error) {
	defer f.wg.Done()
	s := &supervisor{f: f, ready: ready, first: true}
	bind := f.spec.Bind
	for {
		l, err := f.spec.Tunnel.Listen(f.ctx, bind)
		if err == nil && f.ctx.Err() != nil {
			_ = l.Close()
			err = f.ctx.Err()
		}
		if err != nil {
			if !s.failed(err) {
				return
			}
			continue
		}
		bind = pinPort(bind, l.Addr())
		f.mu.Lock()
		if f.ctx.Err() != nil { // stop already ran and missed this listener
			f.mu.Unlock()
			_ = l.Close()
			if s.first {
				ready <- f.ctx.Err()
			}
			return
		}
		f.ln = l
		f.info.Bind = bind
		f.mu.Unlock()
		s.up()
		f.acceptLoop(l, func(ctx context.Context) (net.Conn, error) { return f.m.DialLocal(ctx, f.spec.Target) })
		_ = l.Close()
		if f.ctx.Err() != nil {
			return
		}
		s.down()
	}
}

// pinPort replaces a 0 port in bind by the port the host allocated, so a
// reconnect listens on the same address.
func pinPort(bind string, a net.Addr) string {
	host, port, err := net.SplitHostPort(bind)
	if err != nil || port != "0" {
		return bind
	}
	if ta, ok := a.(*net.TCPAddr); ok && ta.Port != 0 {
		return net.JoinHostPort(host, strconv.Itoa(ta.Port))
	}
	return bind
}

// acceptLocal serves the local listener of a local forward.
func (f *Forward) acceptLocal() {
	defer f.wg.Done()
	f.acceptLoop(f.ln, func(ctx context.Context) (net.Conn, error) { return f.spec.Tunnel.Dial(ctx, f.spec.Target) })
}

// acceptLoop accepts until l fails, piping every connection to dial().
func (f *Forward) acceptLoop(l net.Listener, dial func(context.Context) (net.Conn, error)) {
	for {
		c, err := l.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && f.ctx.Err() == nil {
				continue
			}
			return
		}
		f.serve(c, dial)
	}
}

// serve handles one accepted connection in its own goroutine.
func (f *Forward) serve(c net.Conn, dial func(context.Context) (net.Conn, error)) {
	if !f.track(c) {
		_ = c.Close()
		return
	}
	f.total.Add(1)
	f.active.Add(1)
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		defer f.active.Add(-1)
		defer f.untrack(c)
		ctx, cancel := context.WithTimeout(f.ctx, f.m.DialTimeout)
		rc, err := dial(ctx)
		cancel()
		if err != nil {
			f.failed.Add(1)
			f.mu.Lock()
			f.info.LastErr, f.info.LastErrAt = err.Error(), f.m.Now()
			f.mu.Unlock()
			return
		}
		if !f.track(rc) {
			_ = rc.Close()
			return
		}
		defer f.untrack(rc)
		pipe(c, rc, &f.sent, &f.recv)
	}()
}

// track registers c for closing on stop; false once the forward is stopping.
func (f *Forward) track(c net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ctx.Err() != nil {
		return false
	}
	f.conns[c] = struct{}{}
	return true
}

func (f *Forward) untrack(c net.Conn) {
	f.mu.Lock()
	delete(f.conns, c)
	f.mu.Unlock()
	_ = c.Close()
}

type closeWriter interface{ CloseWrite() error }

// pipe copies both directions, half-closing where possible, and returns when
// both are done or either fails.
func pipe(a, b net.Conn, aToB, bToA *atomic.Int64) {
	done := make(chan error, 2)
	cp := func(dst, src net.Conn, n *atomic.Int64) {
		_, err := io.Copy(&counter{w: dst, n: n}, src)
		if err == nil {
			// Without a half-close the peer would never see the end.
			err = io.EOF
			if cw, ok := dst.(closeWriter); ok {
				err = cw.CloseWrite()
			}
		}
		done <- err
	}
	go cp(b, a, aToB)
	go cp(a, b, bToA)
	if err := <-done; err != nil {
		_ = a.Close()
		_ = b.Close()
	}
	<-done //nolint:errcheck // the second direction only needs to finish; its error changes nothing
}

type counter struct {
	w io.Writer
	n *atomic.Int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}
