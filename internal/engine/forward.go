package engine

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/forward"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// poolTunnel binds a forward to the SSH pool and a host's target.
type poolTunnel struct {
	pool *sshpool.Pool
	t    *sshpool.Target
}

func (p poolTunnel) Watch(ctx context.Context) (<-chan struct{}, error) {
	return p.pool.Watch(ctx, p.t)
}
func (p poolTunnel) Dial(ctx context.Context, addr string) (net.Conn, error) {
	return p.pool.Dial(ctx, p.t, addr)
}
func (p poolTunnel) Listen(ctx context.Context, addr string) (net.Listener, error) {
	return p.pool.Listen(ctx, p.t, addr)
}

func isHostKeyErr(err error) bool {
	var hk *sshpool.HostKeyError
	return errors.As(err, &hk)
}

// openTimeout bounds the first connection attempt of a new forward.
const openTimeout = time.Minute

// Forward opens, lists and closes port forwards. Forwards belong to the
// caller's namespace and live until closed, their host is removed or the
// server stops; they are not tied to sessions.
func (e *Engine) Forward(ctx context.Context, c core.Caller, req core.ForwardRequest) (*core.Response, error) {
	switch req.Action {
	case core.ForwardOpen:
		return e.forwardOpen(ctx, c, req, false)
	case core.ForwardList, "":
		return e.forwardList(c, req.Host), nil
	case core.ForwardClose:
		return e.forwardClose(c, req)
	}
	return nil, core.Errf(core.ErrBadRequest, "invalid forward action %q (open | list | close)", req.Action)
}

func (e *Engine) forwardList(c core.Caller, host string) *core.Response {
	now := e.now()
	var lines []string
	infos := []forward.Info{}
	for _, in := range e.fwd.List(c.Namespace) {
		if host != "" && in.Host != host {
			continue
		}
		infos = append(infos, in)
		lines = append(lines, forward.Line(in, now))
	}
	if len(lines) == 0 {
		return &core.Response{Text: "no forwards", Data: infos}
	}
	return &core.Response{Text: strings.Join(lines, "\n"), Data: infos}
}

func (e *Engine) forwardClose(c core.Caller, req core.ForwardRequest) (*core.Response, error) {
	if req.ID == "" {
		return nil, core.Errf(core.ErrBadRequest, "id required (or \"all\")")
	}
	var closed []forward.Info
	if req.ID == "all" {
		closed = e.fwd.CloseWhere(func(in forward.Info) bool {
			return in.Namespace == c.Namespace && (req.Host == "" || in.Host == req.Host)
		})
	} else {
		in, err := e.fwd.Close(c.Namespace, req.ID)
		if err != nil {
			return nil, core.Errf(core.ErrNotFound, "forward %s not found", req.ID)
		}
		closed = []forward.Info{in}
	}
	if len(closed) == 0 {
		return &core.Response{Text: "no forwards", Data: closed}, nil
	}
	lines := make([]string, 0, len(closed))
	for _, in := range closed {
		e.logForward(c, in, "forward_close", "")
		lines = append(lines, forward.Line(in, e.now()))
	}
	return &core.Response{Text: strings.Join(lines, "\n"), Data: closed}, nil
}

// forwardOpen opens a forward; retry keeps it (reconnecting) when the host
// cannot be reached yet.
func (e *Engine) forwardOpen(ctx context.Context, c core.Caller, req core.ForwardRequest, retry bool) (*core.Response, error) {
	if req.Name != "" {
		p, ok := e.cfg.Forwards[req.Name]
		if !ok {
			return nil, core.Errf(core.ErrNotFound, "unknown forward preset %q", req.Name)
		}
		for _, in := range e.fwd.List(c.Namespace) {
			if in.Name == req.Name && in.State != forward.StateFailed {
				return &core.Response{Text: "already open: " + forward.Line(in, e.now()) + "\n" + forward.Hint(in), Data: in}, nil
			}
		}
		req = mergePreset(req, p)
	}
	host, mode, err := e.forwardHost(c, req)
	if err != nil {
		return nil, err
	}
	if mode == core.ModeReadonly {
		return nil, core.Errf(core.ErrForbidden, "port forwarding is not allowed in readonly mode")
	}
	spec, err := e.forwardSpec(c, req)
	if err != nil {
		return nil, err
	}
	t, err := e.resolve(host)
	if err != nil {
		return nil, coreErr(err)
	}
	spec.Namespace, spec.Host, spec.Name, spec.Retry = c.Namespace, host, req.Name, retry
	spec.Tunnel = poolTunnel{pool: e.pool, t: t}
	spec.Permanent = isHostKeyErr
	spec.OnState = func(in forward.Info) {
		if in.State != forward.StateClosed {
			e.logForward(c, in, "forward_state", in.Error)
		}
	}

	octx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	in, err := e.fwd.Open(octx, spec)
	if err != nil {
		e.log(c, audit.Record{Action: "forward_open", Host: host, Mode: mode,
			Cmd: describeSpec(spec), Decision: Allow.String(), Error: err.Error()})
		if isHostKeyErr(err) {
			return nil, core.Errf(core.ErrForbidden, "%v", err)
		}
		return nil, core.Errf(core.ErrBadRequest, "forward: %v", err)
	}
	e.logForward(c, in, "forward_open", "")
	text := forward.Line(in, e.now()) + "\n" + forward.Hint(in)
	if in.Probe != "" {
		text += "\n" + in.Probe
	}
	return &core.Response{Text: text, Data: in}, nil
}

// mergePreset fills the request from a config preset; request fields win.
func mergePreset(req core.ForwardRequest, p config.ForwardPreset) core.ForwardRequest {
	if req.Host == "" && req.Session == "" {
		req.Host = p.Host
	}
	if req.Remote == "" {
		req.Remote = p.Remote
	}
	if req.Local == "" {
		req.Local = p.Local
	}
	req.Reverse = req.Reverse || p.Reverse
	return req
}

// forwardHost resolves the host of a forward and the mode it is opened in:
// the session's mode when a session is given, else the host's starting mode,
// capped by the host's and the caller's ceilings.
func (e *Engine) forwardHost(c core.Caller, req core.ForwardRequest) (string, string, error) {
	if req.Session != "" {
		s, err := e.resolveSession(c, req.Host, req.Session)
		if err != nil {
			return "", "", err
		}
		return s.Host, effectiveMode(c, s, false), nil
	}
	host, err := e.pickHost(c, req.Host)
	if err != nil {
		return "", "", err
	}
	h, _ := e.cfg.Host(host)
	m := h.Mode
	if m == "" {
		m = e.cfg.Defaults.Mode
	}
	for _, ceil := range []string{h.MaxMode, c.MaxMode} {
		if ceil != "" && rank(m) > rank(ceil) {
			m = ceil
		}
	}
	return host, m, nil
}

// forwardSpec validates the addresses of a request.
func (e *Engine) forwardSpec(c core.Caller, req core.ForwardRequest) (forward.Spec, error) {
	if req.Remote == "" {
		return forward.Spec{}, core.Errf(core.ErrBadRequest, "remote required (port or host:port on the host)")
	}
	remote, err := config.ParseAddr(req.Remote, "localhost")
	if err != nil {
		return forward.Spec{}, core.Errf(core.ErrBadRequest, "remote: %v", err)
	}
	if req.Reverse {
		if c.Client == core.ClientMCP && !e.cfg.Agents.RemoteForwards {
			return forward.Spec{}, core.Errf(core.ErrForbidden,
				"reverse forwards expose this machine to the host; enable agents.remote_forwards in the config")
		}
		if req.Local == "" {
			return forward.Spec{}, core.Errf(core.ErrBadRequest, "local required for a reverse forward (local port or host:port to connect to)")
		}
		local, err := config.ParseAddr(req.Local, "127.0.0.1")
		if err != nil {
			return forward.Spec{}, core.Errf(core.ErrBadRequest, "local: %v", err)
		}
		return forward.Spec{Kind: forward.Remote, Bind: remote, Target: local}, nil
	}
	spec := forward.Spec{Kind: forward.Local, Target: remote, Probe: true}
	if req.Local == "" {
		_, port, _ := net.SplitHostPort(remote)
		spec.Bind, spec.Fallback = net.JoinHostPort("127.0.0.1", port), true
	} else if spec.Bind, err = config.ParseAddr(req.Local, "127.0.0.1"); err != nil {
		return forward.Spec{}, core.Errf(core.ErrBadRequest, "local: %v", err)
	}
	if restrictedLocal(c) && !loopback(spec.Bind) {
		return forward.Spec{}, core.Errf(core.ErrForbidden, "local forwards of agents and token holders listen on loopback only (got %s)", spec.Bind)
	}
	return spec, nil
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func describeSpec(s forward.Spec) string {
	if s.Kind == forward.Remote {
		return "R " + s.Bind + " -> local " + s.Target
	}
	return "L " + s.Bind + " -> " + s.Target
}

func (e *Engine) logForward(c core.Caller, in forward.Info, action, errText string) {
	cmd := "L " + in.Bind + " -> " + in.Target
	if in.Kind == forward.Remote {
		cmd = "R " + in.Bind + " -> local " + in.Target
	}
	e.log(c, audit.Record{Action: action, Host: in.Host, Cmd: in.ID + " " + cmd + " " + in.State,
		Decision: Allow.String(), Error: errText})
}

// StartForwards opens the config presets marked autostart in the local
// namespace. A host that cannot be reached yet is retried in the background;
// the returned errors are configuration problems.
func (e *Engine) StartForwards(ctx context.Context) []error {
	var errs []error
	names := make([]string, 0, len(e.cfg.Forwards))
	for name := range e.cfg.Forwards {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !e.cfg.Forwards[name].Autostart {
			continue
		}
		if _, err := e.forwardOpen(ctx, core.Caller{Client: core.ClientCLI}, core.ForwardRequest{Name: name}, true); err != nil {
			errs = append(errs, errors.New("forward "+name+": "+err.Error()))
		}
	}
	return errs
}
