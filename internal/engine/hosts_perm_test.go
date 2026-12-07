package engine

import (
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func enableAgents(maxMode string) func(*config.Config) {
	return func(c *config.Config) {
		c.Agents.ManageHosts = true
		c.Agents.MaxMode = maxMode
	}
}

func TestHostAgentForbiddenWhenDisabled(t *testing.T) {
	h := newHostEnv(t, nil)
	for _, req := range []core.HostRequest{h.addReq("x"), {Action: core.HostRm, Alias: "test"}} {
		_, err := h.host(agentCaller, req)
		wantErrCode(t, err, core.ErrForbidden)
		if !strings.Contains(err.Error(), "host management by agents is disabled (set agents.manage_hosts: true)") {
			t.Errorf("error: %v", err)
		}
	}
	if _, ok := h.cfg.Host("x"); ok {
		t.Error("host added")
	}
}

func TestHostAgentRejectsSecretValues(t *testing.T) {
	h := newHostEnv(t, enableAgents(""))
	for _, mod := range []func(*core.HostRequest){
		func(r *core.HostRequest) { r.PasswordValue = "x" },
		func(r *core.HostRequest) { r.PassphraseValue = "x" },
	} {
		req := h.addReq("x")
		mod(&req)
		_, err := h.host(agentCaller, req)
		wantErrCode(t, err, core.ErrBadRequest)
		contains(t, err.Error(), "pass secrets as references (env:/file:/keyring); never inline")
	}
	if len(h.mem.M) != 0 {
		t.Errorf("secret stored: %v", h.mem.M)
	}
}

func TestHostAgentMaxModeCapping(t *testing.T) {
	tests := []struct {
		name      string
		agentMax  string
		callerMax string
		req       func(*core.HostRequest)
		wantMax   string
		wantMode  string
	}{
		{"default ceiling is standard", "", "", func(r *core.HostRequest) { r.MaxMode = core.ModeFull }, "standard", ""},
		{"unset max gets ceiling", "", "", func(*core.HostRequest) {}, "standard", ""},
		{"lower request kept", "", "", func(r *core.HostRequest) { r.MaxMode = core.ModeReadonly }, "readonly", ""},
		{"mode capped", "readonly", "", func(r *core.HostRequest) { r.Mode = core.ModeStandard }, "readonly", "readonly"},
		{"full allowed by config", "full", "", func(r *core.HostRequest) { r.MaxMode = core.ModeFull }, "full", ""},
		{"token max wins", "full", "readonly", func(r *core.HostRequest) { r.MaxMode = core.ModeFull }, "readonly", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHostEnv(t, enableAgents(tc.agentMax))
			req := h.addReq("ag")
			tc.req(&req)
			c := agentCaller
			c.MaxMode = tc.callerMax
			h.mustHost(c, req)
			got, _ := h.cfg.Host("ag")
			if got.MaxMode != tc.wantMax || got.Mode != tc.wantMode || got.Origin != "agent" {
				t.Errorf("host = max %q mode %q origin %q, want max %q mode %q origin agent",
					got.MaxMode, got.Mode, got.Origin, tc.wantMax, tc.wantMode)
			}
		})
	}
}

func TestHostAgentOriginPersistedAndRemovable(t *testing.T) {
	h := newHostEnv(t, enableAgents(""))
	h.mustHost(agentCaller, h.addReq("ag"))
	contains(t, fileText(t, h.path), "origin: agent")
	// Agents may replace and remove their own hosts.
	req := h.addReq("ag")
	req.Replace = true
	h.mustHost(agentCaller, req)
	h.mustHost(agentCaller, core.HostRequest{Action: core.HostRm, Alias: "ag"})
	if _, ok := h.cfg.Host("ag"); ok {
		t.Error("agent host not removed")
	}
}

func TestHostAgentCannotTouchOperatorHosts(t *testing.T) {
	h := newHostEnv(t, enableAgents(""))
	_, err := h.host(agentCaller, core.HostRequest{Action: core.HostRm, Alias: "test"})
	wantErrCode(t, err, core.ErrForbidden)
	req := h.addReq("test")
	req.Replace = true
	_, err = h.host(agentCaller, req)
	wantErrCode(t, err, core.ErrForbidden)
	if got, _ := h.cfg.Host("test"); got.Origin != "" {
		t.Errorf("operator host modified: %+v", got)
	}
	// The operator CLI may remove anything.
	h.mustHost(cliCaller, core.HostRequest{Action: core.HostRm, Alias: "test", Temporary: true})
}

func TestHostRestrictedTokenForbidden(t *testing.T) {
	h := newHostEnv(t, enableAgents(""))
	for _, c := range []core.Caller{
		{Client: core.ClientMCP, Hosts: []string{"test"}},
		{Client: core.ClientCLI, Hosts: []string{"test"}},
	} {
		_, err := h.host(c, h.addReq("x"))
		wantErrCode(t, err, core.ErrForbidden)
		_, err = h.host(c, core.HostRequest{Action: core.HostRm, Alias: "test"})
		wantErrCode(t, err, core.ErrForbidden)
	}
	if _, ok := h.cfg.Host("test"); !ok {
		t.Error("host removed by restricted token")
	}
}

func TestHostCallerMaxModeCapsCLIHosts(t *testing.T) {
	h := newHostEnv(t, nil)
	c := core.Caller{Client: core.ClientCLI, MaxMode: core.ModeReadonly}
	req := h.addReq("ro")
	req.MaxMode = core.ModeFull
	h.mustHost(c, req)
	if got, _ := h.cfg.Host("ro"); got.MaxMode != core.ModeReadonly || got.Origin != "" {
		t.Errorf("host = %+v", got)
	}
}

func TestHostAuditRecord(t *testing.T) {
	path := t.TempDir() + "/audit.jsonl"
	h := newHostEnv(t, func(c *config.Config) { c.Audit.File = path })
	req := h.addReq("au")
	req.PasswordValue = "super-secret-value"
	h.mustHost(cliCaller, req)
	h.mustHost(cliCaller, core.HostRequest{Action: core.HostRm, Alias: "au"})
	if err := h.eng.audit.Close(); err != nil {
		t.Fatal(err)
	}
	log := fileText(t, path)
	contains(t, log, `"action":"host_add"`, `"action":"host_rm"`, `"host":"au"`)
	if strings.Contains(log, "super-secret-value") {
		t.Error("secret in audit log")
	}
}

func TestParseAddress(t *testing.T) {
	tests := []struct {
		in         string
		user, host string
		port       int
		bad        bool
	}{
		{"example.com", "", "example.com", 0, false},
		{"root@1.2.3.4", "root", "1.2.3.4", 0, false},
		{"root@1.2.3.4:2222", "root", "1.2.3.4", 2222, false},
		{"h:22", "", "h", 22, false},
		{"[::1]:2200", "", "::1", 2200, false},
		{"u@[fe80::1]", "u", "fe80::1", 0, false},
		{"fe80::1", "", "fe80::1", 0, false},
		{"", "", "", 0, true},
		{"@h", "", "", 0, true},
		{"h:abc", "", "", 0, true},
		{"h:0", "", "", 0, true},
		{"h:70000", "", "", 0, true},
		{"[::1", "", "", 0, true},
		{"[::1]x", "", "", 0, true},
	}
	for _, tc := range tests {
		user, host, port, err := parseAddress(tc.in)
		if tc.bad {
			if err == nil {
				t.Errorf("%q: want error, got %q %q %d", tc.in, user, host, port)
			}
			continue
		}
		if err != nil || user != tc.user || host != tc.host || port != tc.port {
			t.Errorf("%q = (%q, %q, %d, %v), want (%q, %q, %d)", tc.in, user, host, port, err, tc.user, tc.host, tc.port)
		}
	}
}

func TestHostExplicitFieldsOverrideAddress(t *testing.T) {
	h := newHostEnv(t, nil)
	req := h.addReq("ov")
	req.Address, req.User, req.Port = "alice@127.0.0.1:2200", h.srv2.User(), h.srv2.Port()
	h.mustHost(cliCaller, req)
	got, _ := h.cfg.Host("ov")
	if got.User != h.srv2.User() || got.Port != h.srv2.Port() || got.Address != "127.0.0.1" {
		t.Errorf("host = %+v", got)
	}
}

func TestHostConcurrentAdds(t *testing.T) {
	h := newHostEnv(t, nil)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			_, err := h.eng.Host(ctxT(t), cliCaller, h.addReq("same"))
			errs <- err
		}()
	}
	ok := 0
	for i := 0; i < 8; i++ {
		if err := <-errs; err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Errorf("%d concurrent adds succeeded, want 1", ok)
	}
}
