package engine

import (
	"errors"
	"slices"
	"sort"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// rank orders modes: readonly < standard < full. Unknown modes rank as standard.
func rank(mode string) int {
	switch mode {
	case core.ModeReadonly:
		return 0
	case core.ModeFull:
		return 2
	}
	return 1
}

// hostAllowed reports whether the caller may use host.
func hostAllowed(c core.Caller, host string) bool {
	return len(c.Hosts) == 0 || slices.Contains(c.Hosts, host)
}

// allowedHosts lists configured hosts the caller may use, sorted.
func (e *Engine) allowedHosts(c core.Caller) []string {
	var out []string
	for name := range e.cfg.Hosts {
		if hostAllowed(c, name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// pickHost validates host or, when empty, selects the only allowed host.
func (e *Engine) pickHost(c core.Caller, host string) (string, error) {
	if host == "" {
		hosts := e.allowedHosts(c)
		switch len(hosts) {
		case 0:
			return "", core.Errf(core.ErrBadRequest, "no hosts configured")
		case 1:
			return hosts[0], nil
		}
		return "", core.Errf(core.ErrBadRequest, "host or session required (hosts: %s)", strings.Join(hosts, ", "))
	}
	if _, ok := e.cfg.Hosts[host]; !ok {
		return "", core.Errf(core.ErrNotFound, "unknown host %q", host)
	}
	if !hostAllowed(c, host) {
		return "", core.Errf(core.ErrForbidden, "host %q is not allowed for this caller", host)
	}
	return host, nil
}

// visible reports whether session sid belongs to the caller's namespace.
func (e *Engine) visible(c core.Caller, sid string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.owners[sid] == c.Namespace
}

// lookupSession returns session id if the caller may use it.
func (e *Engine) lookupSession(c core.Caller, id string) (*session.Session, error) {
	s, err := e.mgr.Get(id)
	if err != nil {
		return nil, err
	}
	// Foreign sessions look like missing ones.
	if !e.visible(c, id) {
		return nil, core.Errf(core.ErrNotFound, "session %s not found (closed or expired)", id)
	}
	if !hostAllowed(c, s.Host) {
		return nil, core.Errf(core.ErrForbidden, "host %q is not allowed for this caller", s.Host)
	}
	return s, nil
}

// resolveSession finds the session a call targets: an explicit id, else the
// default session of host (or of the only configured host).
func (e *Engine) resolveSession(c core.Caller, host, sid string) (*session.Session, error) {
	if sid != "" {
		s, err := e.lookupSession(c, sid)
		if err != nil {
			return nil, err
		}
		if host != "" && host != s.Host {
			return nil, core.Errf(core.ErrBadRequest, "session %s belongs to host %s, not %s", sid, s.Host, host)
		}
		return s, nil
	}
	h, err := e.pickHost(c, host)
	if err != nil {
		return nil, err
	}
	return e.defaultSession(c, h)
}

// defaultSession returns the implicit session of host; callers with a
// namespace get their own so tokens cannot share state.
func (e *Engine) defaultSession(c core.Caller, host string) (*session.Session, error) {
	if c.Namespace == "" {
		return e.mgr.Default(host)
	}
	key := c.Namespace + "\x00" + host
	e.mu.Lock()
	defer e.mu.Unlock()
	if id := e.nsDefaults[key]; id != "" {
		if s, err := e.mgr.Get(id); err == nil {
			return s, nil
		}
	}
	s, err := e.mgr.Open(host, session.Opts{})
	if err != nil {
		return nil, err
	}
	e.owners[s.ID] = c.Namespace
	e.nsDefaults[key] = s.ID
	return s, nil
}

// effectiveMode is the mode a call runs under: the session mode capped by
// the caller's MaxMode, or readonly when the call asks for it.
func effectiveMode(c core.Caller, sess *session.Session, readonly bool) string {
	m := sess.Mode()
	if c.MaxMode != "" && rank(m) > rank(c.MaxMode) {
		m = c.MaxMode
	}
	if readonly {
		m = core.ModeReadonly
	}
	return m
}

// checkMaxMode rejects a mode above the caller's ceiling.
func checkMaxMode(c core.Caller, mode string) error {
	if mode != "" && c.MaxMode != "" && rank(mode) > rank(c.MaxMode) {
		return core.Errf(core.ErrForbidden, "mode %s exceeds the maximum allowed for this caller (%s)", mode, c.MaxMode)
	}
	return nil
}

// coreErr converts an infrastructure error to a typed engine error.
func coreErr(err error) error {
	if err == nil {
		return nil
	}
	var ce *core.Error
	if errors.As(err, &ce) {
		return err
	}
	var hk *sshpool.HostKeyError
	if errors.As(err, &hk) {
		return core.Errf(core.ErrForbidden, "%v", hk)
	}
	return core.Errf(core.ErrInternal, "%v", err)
}
