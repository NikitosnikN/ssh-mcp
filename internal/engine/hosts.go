package engine

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/forward"
	"github.com/NikitosnikN/ssh-mcp/internal/secret"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// originAgent marks hosts added through MCP.
const originAgent = "agent"

// hostResult is the structured outcome of a host add.
type hostResult struct {
	hostInfo
	Auth      string `json:"auth"`
	Saved     string `json:"saved,omitempty"` // config file path
	Temporary bool   `json:"temporary,omitempty"`
	HostKey   string `json:"hostkey,omitempty"` // SHA256 fingerprint when trusted
	Replaced  bool   `json:"replaced,omitempty"`
}

// Host adds or removes a host alias at runtime.
func (e *Engine) Host(ctx context.Context, c core.Caller, req core.HostRequest) (*core.Response, error) {
	agent := c.Client == core.ClientMCP
	if err := e.authorizeHostCall(c, agent, req); err != nil {
		e.log(c, audit.Record{Action: "host_" + req.Action, Host: req.Alias, Decision: "deny", Reason: err.Error()})
		return nil, err
	}
	e.hostMu.Lock()
	defer e.hostMu.Unlock()
	switch req.Action {
	case core.HostAdd:
		return e.hostAdd(ctx, c, agent, req)
	case core.HostRm:
		return e.hostRm(c, agent, req)
	}
	return nil, core.Errf(core.ErrBadRequest, "invalid host action %q (add | rm)", req.Action)
}

// authorizeHostCall applies the caller-level rules shared by add and rm.
func (e *Engine) authorizeHostCall(c core.Caller, agent bool, req core.HostRequest) error {
	if len(c.Hosts) > 0 {
		return core.Errf(core.ErrForbidden, "host management is not allowed for host-restricted tokens")
	}
	if !agent {
		return nil
	}
	if !e.cfg.Agents.ManageHosts {
		return core.Errf(core.ErrForbidden, "host management by agents is disabled (set agents.manage_hosts: true)")
	}
	if req.PasswordValue != "" || req.PassphraseValue != "" {
		return core.Errf(core.ErrBadRequest, "pass secrets as references (env:/file:/keyring); never inline")
	}
	return nil
}

// modeCeiling is the highest mode a host created by c may be granted
// ("" = unlimited).
func (e *Engine) modeCeiling(c core.Caller, agent bool) string {
	ceil := c.MaxMode
	if agent {
		limit := e.cfg.Agents.MaxMode
		if limit == "" {
			limit = core.ModeStandard
		}
		if ceil == "" || rank(limit) < rank(ceil) {
			ceil = limit
		}
	}
	return ceil
}

// buildHost converts a request into a config host, enforcing mode ceilings.
func (e *Engine) buildHost(c core.Caller, agent bool, req core.HostRequest) (config.Host, error) {
	h := config.Host{
		Identity: req.Identity, Password: req.Password, Passphrase: req.Passphrase,
		SSHConfig: req.SSHConfig, ProxyJump: req.ProxyJump, KnownHosts: req.KnownHosts,
		Mode: req.Mode, MaxMode: req.MaxMode, Port: req.Port, User: req.User,
	}
	if req.Address != "" {
		user, addr, port, err := parseAddress(req.Address)
		if err != nil {
			return h, core.Errf(core.ErrBadRequest, "%v", err)
		}
		h.Address = addr
		if h.User == "" {
			h.User = user
		}
		if h.Port == 0 {
			h.Port = port
		}
	}
	if h.Address == "" && h.SSHConfig == "" {
		return h, core.Errf(core.ErrBadRequest, "address or ssh_config required")
	}
	if h.Port < 0 || h.Port > 65535 {
		return h, core.Errf(core.ErrBadRequest, "invalid port %d", h.Port)
	}
	for _, ref := range []string{h.Password, h.Passphrase} {
		if err := secret.ValidRef(ref); err != nil {
			return h, core.Errf(core.ErrBadRequest, "%v", err)
		}
	}
	if ceil := e.modeCeiling(c, agent); ceil != "" {
		if h.MaxMode == "" {
			h.MaxMode = ceil
		}
		h.MaxMode = capMode(h.MaxMode, ceil)
		h.Mode = capMode(h.Mode, ceil)
	}
	if agent {
		h.Origin = originAgent
	}
	return h, nil
}

func (e *Engine) hostAdd(ctx context.Context, c core.Caller, agent bool, req core.HostRequest) (*core.Response, error) {
	alias := req.Alias
	if !config.ValidAlias(alias) {
		return nil, core.Errf(core.ErrBadRequest, "invalid host alias %q (letters, digits, '.', '_', '-'; max 64 chars)", alias)
	}
	prev, had := e.cfg.Host(alias)
	switch {
	case had && !req.Replace:
		return nil, core.Errf(core.ErrBadRequest, "host %s exists (use replace)", alias)
	case had && agent && prev.Origin != originAgent:
		return nil, core.Errf(core.ErrForbidden, "host %s is defined by the operator; agents cannot replace it", alias)
	}
	h, err := e.buildHost(c, agent, req)
	if err != nil {
		return nil, err
	}

	tx := &secretTx{alias: alias}
	for _, s := range []struct {
		value, kind string
		ref         *string
	}{
		{req.PasswordValue, secret.KindPassword, &h.Password},
		{req.PassphraseValue, secret.KindPassphrase, &h.Passphrase},
	} {
		if s.value == "" {
			continue
		}
		ref, serr := tx.store(s.kind, s.value)
		if serr != nil {
			tx.rollback()
			return nil, core.Errf(core.ErrInternal, "store %s for %s: %v", s.kind, alias, serr)
		}
		*s.ref = ref
	}

	restore := func() {
		if had {
			_ = e.cfg.SetHost(alias, prev)
		} else {
			e.cfg.RemoveHost(alias)
		}
		tx.rollback()
	}
	if err := e.cfg.SetHost(alias, h); err != nil {
		tx.rollback()
		return nil, core.Errf(core.ErrBadRequest, "%v", err)
	}
	h, _ = e.cfg.Host(alias) // with ~ expanded
	target, err := e.resolve(alias)
	if err != nil {
		restore()
		return nil, core.Errf(core.ErrBadRequest, "host %s: %v", alias, err)
	}
	res := hostResult{hostInfo: e.hostInfoOf(alias, h, true), Auth: authSummary(h), Replaced: had, Temporary: req.Temporary}
	if req.Trust {
		fp, terr := sshpool.Trust(ctx, target, h.KnownHosts)
		if terr != nil {
			restore()
			return nil, core.Errf(core.ErrBadRequest, "trust %s: %v", alias, terr)
		}
		res.HostKey = fp
	}
	if !req.Temporary {
		path := e.cfg.SavePath()
		if serr := config.SaveHost(path, alias, h); serr != nil {
			restore()
			return nil, core.Errf(core.ErrInternal, "save host %s: %v", alias, serr)
		}
		res.Saved = path
	}
	if had {
		e.dropHost(alias)
		e.dropReplacedSecrets(alias, prev, h)
	}
	e.log(c, audit.Record{Action: "host_add", Host: alias, Mode: h.MaxMode, Decision: addDecision(had, req.Temporary)})
	return &core.Response{Text: addText(res), Data: res}, nil
}

func addDecision(replaced, temporary bool) string {
	d := "add"
	if replaced {
		d = "replace"
	}
	if temporary {
		d += " temporary"
	}
	return d
}

// addText: "added prod root@1.2.3.4:22 mode=standard max=standard auth=key saved=~/x hostkey SHA256:...".
func addText(r hostResult) string {
	verb := "added"
	if r.Replaced {
		verb = "replaced"
	}
	parts := []string{verb, r.Alias, r.Address, "mode=" + r.Mode}
	if r.MaxMode != "" {
		parts = append(parts, "max="+r.MaxMode)
	}
	parts = append(parts, "auth="+r.Auth)
	if r.Temporary {
		parts = append(parts, "temporary")
	} else {
		parts = append(parts, "saved="+tildePath(r.Saved))
	}
	if r.HostKey != "" {
		parts = append(parts, "hostkey "+r.HostKey)
	}
	return strings.Join(parts, " ")
}

// dropReplacedSecrets removes keyring secrets the replacement no longer uses.
func (e *Engine) dropReplacedSecrets(alias string, prev, cur config.Host) {
	old := config.Host{}
	if prev.Password == secret.RefKeyring && cur.Password != secret.RefKeyring {
		old.Password = prev.Password
	}
	if prev.Passphrase == secret.RefKeyring && cur.Passphrase != secret.RefKeyring {
		old.Passphrase = prev.Passphrase
	}
	_ = deleteKeyringSecrets(alias, old)
}

// closeHostSessions closes every session on alias and returns the count.
func (e *Engine) closeHostSessions(alias string) int {
	n := 0
	for _, in := range e.mgr.List() {
		if in.Host == alias && e.mgr.Close(in.ID) == nil {
			n++
		}
	}
	return n
}

// dropHost closes the sessions and port forwards of alias and forgets its
// cached probe results. It returns the number of sessions closed.
func (e *Engine) dropHost(alias string) int {
	n := e.closeHostSessions(alias)
	e.fwd.CloseWhere(func(in forward.Info) bool { return in.Host == alias })
	e.mu.Lock()
	delete(e.probes, alias)
	delete(e.factsCache, alias)
	e.mu.Unlock()
	return n
}

func (e *Engine) hostRm(c core.Caller, agent bool, req core.HostRequest) (*core.Response, error) {
	alias := req.Alias
	h, ok := e.cfg.Host(alias)
	if !ok {
		return nil, core.Errf(core.ErrNotFound, "unknown host %q", alias)
	}
	if agent && h.Origin != originAgent {
		return nil, core.Errf(core.ErrForbidden, "host %s is defined by the operator; agents cannot remove it", alias)
	}
	if !req.Temporary {
		if err := config.DeleteHost(e.cfg.SavePath(), alias); err != nil {
			return nil, core.Errf(core.ErrInternal, "update %s: %v", e.cfg.SavePath(), err)
		}
	}
	e.cfg.RemoveHost(alias)
	n := e.dropHost(alias)
	text := fmt.Sprintf("removed %s (closed %d session%s)", alias, n, plural(n))
	if !req.KeepSecrets {
		if err := deleteKeyringSecrets(alias, h); err != nil {
			text += "; keyring cleanup failed"
		}
	}
	e.log(c, audit.Record{Action: "host_rm", Host: alias, Decision: "rm"})
	return &core.Response{Text: text, Data: map[string]any{"alias": alias, "closed_sessions": n}}, nil
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// hostInfoOf renders a host for listings; withDefaultPort shows port 22 for
// hosts that do not set one (used by the add response).
func (e *Engine) hostInfoOf(alias string, h config.Host, withDefaultPort bool) hostInfo {
	addr := h.Address
	if addr == "" {
		addr = "(ssh_config)"
	}
	switch {
	case h.Port != 0:
		addr += ":" + strconv.Itoa(h.Port)
	case withDefaultPort && h.Address != "":
		addr += ":22"
	}
	if h.User != "" {
		addr = h.User + "@" + addr
	}
	mode := h.Mode
	if mode == "" {
		mode = e.cfg.Defaults.Mode
	}
	mode = capMode(mode, h.MaxMode) // show the mode sessions actually start in
	return hostInfo{Alias: alias, Address: addr, Mode: mode, MaxMode: h.MaxMode, Origin: h.Origin}
}
