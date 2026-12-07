package engine

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
)

// Session opens, lists, closes and configures sessions, and lists hosts.
func (e *Engine) Session(_ context.Context, c core.Caller, req core.SessionRequest) (*core.Response, error) {
	switch req.Action {
	case "hosts":
		return e.hosts(c), nil
	case "list", "":
		return e.sessionList(c), nil
	case "open":
		return e.sessionOpen(c, req)
	case "close":
		if req.Session == "" {
			return nil, core.Errf(core.ErrBadRequest, "session id required")
		}
		s, err := e.lookupSession(c, req.Session)
		if err != nil {
			return nil, err
		}
		e.log(c, audit.Record{Action: "session", Host: s.Host, Session: s.ID, Mode: s.Mode(), Decision: "close"})
		if err := e.mgr.Close(s.ID); err != nil {
			return nil, coreErr(err)
		}
		return &core.Response{Text: "closed " + s.ID}, nil
	case "set":
		return e.sessionSet(c, req)
	}
	return nil, core.Errf(core.ErrBadRequest, "invalid session action %q (open | list | close | set | hosts)", req.Action)
}

func (e *Engine) sessionOpen(c core.Caller, req core.SessionRequest) (*core.Response, error) {
	host, err := e.pickHost(c, req.Host)
	if err != nil {
		return nil, err
	}
	if err := checkMaxMode(c, req.Mode); err != nil {
		return nil, err
	}
	s, err := e.mgr.Open(host, session.Opts{Mode: req.Mode, Cwd: req.Cwd, Env: req.Env})
	if err != nil {
		return nil, coreErr(err)
	}
	e.mu.Lock()
	e.owners[s.ID] = c.Namespace
	e.mu.Unlock()
	e.log(c, audit.Record{Action: "session", Host: host, Session: s.ID, Mode: s.Mode(), Decision: "open"})
	return &core.Response{Text: "opened " + sessionLine(s.Info()), Data: s.Info()}, nil
}

func (e *Engine) sessionSet(c core.Caller, req core.SessionRequest) (*core.Response, error) {
	if req.Session == "" {
		return nil, core.Errf(core.ErrBadRequest, "session id required")
	}
	if req.Mode == "" && req.Cwd == "" && len(req.Env) == 0 {
		return nil, core.Errf(core.ErrBadRequest, "session set needs mode, cwd or env")
	}
	if _, err := e.lookupSession(c, req.Session); err != nil {
		return nil, err
	}
	if err := checkMaxMode(c, req.Mode); err != nil {
		return nil, err
	}
	s, err := e.mgr.Set(req.Session, session.Opts{Mode: req.Mode, Cwd: req.Cwd, Env: req.Env})
	if err != nil {
		return nil, coreErr(err)
	}
	if req.Mode != "" {
		e.log(c, audit.Record{Action: "session", Host: s.Host, Session: s.ID, Mode: s.Mode(), Decision: "set mode " + req.Mode})
	}
	return &core.Response{Text: "updated " + sessionLine(s.Info()), Data: s.Info()}, nil
}

func (e *Engine) sessionList(c core.Caller) *core.Response {
	var lines []string
	var kept []session.Info
	for _, in := range e.mgr.List() {
		if !e.visible(c, in.ID) || !hostAllowed(c, in.Host) {
			continue
		}
		kept = append(kept, in)
		lines = append(lines, sessionLine(in))
	}
	if len(lines) == 0 {
		return &core.Response{Text: "no sessions"}
	}
	return &core.Response{Text: strings.Join(lines, "\n"), Data: kept}
}

// sessionLine: "s1 prod standard cwd=/srv default idle=3m".
func sessionLine(in session.Info) string {
	p := []string{in.ID, in.Host, in.Mode}
	if in.Cwd != "" {
		p = append(p, "cwd="+in.Cwd)
	}
	if in.Default {
		p = append(p, "default")
	}
	if len(in.Env) > 0 {
		p = append(p, "env="+strconv.Itoa(len(in.Env)))
	}
	if idle := time.Since(in.LastUsed); idle > time.Minute {
		p = append(p, "idle="+fmt.Sprintf("%dm", int(idle.Minutes())))
	}
	return strings.Join(p, " ")
}

// hostInfo is the structured form of one hosts line.
type hostInfo struct {
	Alias   string `json:"alias"`
	Address string `json:"address"`
	Mode    string `json:"mode"`
	MaxMode string `json:"max_mode,omitempty"`
}

func (e *Engine) hosts(c core.Caller) *core.Response {
	names := e.allowedHosts(c)
	if len(names) == 0 {
		return &core.Response{Text: "no hosts configured"}
	}
	infos := make([]hostInfo, 0, len(names))
	lines := make([]string, 0, len(names))
	for _, n := range names {
		h, ok := e.cfg.Host(n)
		if !ok { // removed since the listing was taken
			continue
		}
		addr := h.Address
		if addr == "" {
			addr = "(ssh_config)"
		}
		if h.Port != 0 {
			addr += ":" + strconv.Itoa(h.Port)
		}
		if h.User != "" {
			addr = h.User + "@" + addr
		}
		mode := h.Mode
		if mode == "" {
			mode = e.cfg.Defaults.Mode
		}
		line := n + " " + addr + " mode=" + mode
		if h.MaxMode != "" {
			line += " max=" + h.MaxMode
		}
		lines = append(lines, line)
		infos = append(infos, hostInfo{Alias: n, Address: addr, Mode: mode, MaxMode: h.MaxMode})
	}
	return &core.Response{Text: strings.Join(lines, "\n"), Data: infos}
}

// Policy explains guard decisions without executing anything.
func (e *Engine) Policy(_ context.Context, _ core.Caller, req core.PolicyRequest) (*core.Response, error) {
	switch req.Action {
	case "show":
		return &core.Response{Text: e.guard.Show(req.Category)}, nil
	case "check", "":
		if strings.TrimSpace(req.Cmd) == "" {
			return nil, core.Errf(core.ErrBadRequest, "cmd required")
		}
		mode := req.Mode
		if mode == "" {
			mode = core.ModeReadonly
		}
		switch mode {
		case core.ModeReadonly, core.ModeStandard, core.ModeFull:
		default:
			return nil, core.Errf(core.ErrBadRequest, "invalid mode %q (readonly | standard | full)", mode)
		}
		d := e.guard.Check(req.Cmd, mode, req.Sandbox)
		return &core.Response{Text: verdictText(d), Data: d}, nil
	}
	return nil, core.Errf(core.ErrBadRequest, "invalid policy action %q (check | show)", req.Action)
}

func verdictText(d GuardDecision) string {
	switch d.Verdict {
	case Allow:
		return "allow"
	case Confirm:
		return "confirm: " + describe(d)
	}
	s := "deny: " + describe(d)
	if d.Cmd != "" {
		s += " [" + d.Cmd + "]"
	}
	return s
}
