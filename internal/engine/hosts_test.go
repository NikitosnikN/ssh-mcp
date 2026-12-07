package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/secret"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

var (
	cliCaller   = core.Caller{Client: core.ClientCLI}
	agentCaller = core.Caller{Client: core.ClientMCP}
)

// hostEnv is an engine with a temp config path and an in-memory keyring.
type hostEnv struct {
	*env
	path string
	mem  *secret.Mem
	srv2 *sshtest.Server
}

func newHostEnv(t *testing.T, tweak func(*config.Config), srvOpts ...sshtest.Option) *hostEnv {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	e := newEnv(t, func(c *config.Config) {
		c.Path = path
		if tweak != nil {
			tweak(c)
		}
	})
	mem := &secret.Mem{}
	old := secret.Backend
	secret.Backend = mem
	t.Cleanup(func() { secret.Backend = old })
	return &hostEnv{env: e, path: path, mem: mem, srv2: sshtest.New(t, srvOpts...)}
}

// addReq targets the second emulator with key auth.
func (h *hostEnv) addReq(alias string) core.HostRequest {
	s := h.srv2
	return core.HostRequest{
		Action: core.HostAdd, Alias: alias, Identity: s.ClientKeyFile(), KnownHosts: s.KnownHostsFile(),
		Address: fmt.Sprintf("%s@%s:%d", s.User(), s.Host(), s.Port()),
	}
}

func (h *hostEnv) host(c core.Caller, r core.HostRequest) (*core.Response, error) {
	h.t.Helper()
	return h.eng.Host(ctxT(h.t), c, r)
}

func (h *hostEnv) mustHost(c core.Caller, r core.HostRequest) *core.Response {
	h.t.Helper()
	resp, err := h.host(c, r)
	if err != nil {
		h.t.Fatalf("Host(%s %s): %v", r.Action, r.Alias, err)
	}
	return resp
}

func fileText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

func TestHostAddThenRun(t *testing.T) {
	h := newHostEnv(t, nil)
	resp := h.mustHost(cliCaller, h.addReq("dyn"))
	contains(t, resp.Text, "added dyn ", fmt.Sprintf(":%d", h.srv2.Port()), "mode=standard", "auth=key", "saved=")
	if strings.Contains(resp.Text, "hostkey") || strings.Contains(resp.Text, "temporary") {
		t.Errorf("unexpected text: %s", resp.Text)
	}
	out := h.run(core.RunRequest{Host: "dyn", Cmds: cmds("echo from-dyn")})
	contains(t, out.Text, "from-dyn")
	if h.srv2.ExecCount() == 0 {
		t.Error("command did not reach the new server")
	}
	yaml := fileText(t, h.path)
	contains(t, yaml, "dyn:", "address: 127.0.0.1")
	if strings.Contains(yaml, "origin") {
		t.Errorf("operator host must not carry origin:\n%s", yaml)
	}
}

func TestHostAddDuplicateAndReplace(t *testing.T) {
	h := newHostEnv(t, nil)
	h.mustHost(cliCaller, h.addReq("dyn"))
	_, err := h.host(cliCaller, h.addReq("dyn"))
	wantErrCode(t, err, core.ErrBadRequest)
	if !strings.Contains(err.Error(), "host dyn exists (use replace)") {
		t.Errorf("error: %v", err)
	}

	// An open session on the replaced host is closed.
	sid := h.mustSession("dyn")
	req := h.addReq("dyn")
	req.Replace, req.Mode = true, core.ModeReadonly
	resp := h.mustHost(cliCaller, req)
	contains(t, resp.Text, "replaced dyn", "mode=readonly")
	if _, err := h.eng.mgr.Get(sid); err == nil {
		t.Error("session of the replaced host is still open")
	}
	contains(t, fileText(t, h.path), "mode: readonly")
}

func (h *hostEnv) mustSession(host string) string {
	h.t.Helper()
	resp, err := h.eng.Session(ctxT(h.t), core.Caller{}, core.SessionRequest{Action: "open", Host: host})
	if err != nil {
		h.t.Fatal(err)
	}
	return strings.Fields(resp.Text)[1]
}

func TestHostRmClosesSessionsAndDeletesFromFile(t *testing.T) {
	h := newHostEnv(t, nil)
	h.mustHost(cliCaller, h.addReq("dyn"))
	h.mustSession("dyn")
	h.mustSession("dyn")
	// A session of another namespace is closed too.
	if _, err := h.eng.Session(ctxT(t), core.Caller{Namespace: "ns1"}, core.SessionRequest{Action: "open", Host: "dyn"}); err != nil {
		t.Fatal(err)
	}
	other := h.mustSession("test")

	resp := h.mustHost(cliCaller, core.HostRequest{Action: core.HostRm, Alias: "dyn"})
	if resp.Text != "removed dyn (closed 3 sessions)" {
		t.Errorf("text = %q", resp.Text)
	}
	if _, ok := h.cfg.Host("dyn"); ok {
		t.Error("host still configured")
	}
	if strings.Contains(fileText(t, h.path), "dyn") {
		t.Errorf("host still in file:\n%s", fileText(t, h.path))
	}
	if _, err := h.eng.mgr.Get(other); err != nil {
		t.Errorf("unrelated session closed: %v", err)
	}
	_, err := h.host(cliCaller, core.HostRequest{Action: core.HostRm, Alias: "dyn"})
	wantErrCode(t, err, core.ErrNotFound)
}

func TestHostTemporaryDoesNotWriteFile(t *testing.T) {
	h := newHostEnv(t, nil)
	req := h.addReq("tmp")
	req.Temporary = true
	resp := h.mustHost(cliCaller, req)
	contains(t, resp.Text, "added tmp", "temporary")
	if strings.Contains(resp.Text, "saved=") {
		t.Errorf("text = %s", resp.Text)
	}
	if _, err := os.Stat(h.path); err == nil {
		t.Error("config file written for a temporary host")
	}
	if _, ok := h.cfg.Host("tmp"); !ok {
		t.Fatal("temporary host missing in memory")
	}
	// A permanent host survives a temporary rm in the file.
	h.mustHost(cliCaller, h.addReq("keep"))
	h.mustHost(cliCaller, core.HostRequest{Action: core.HostRm, Alias: "keep", Temporary: true})
	contains(t, fileText(t, h.path), "keep:")
	if _, ok := h.cfg.Host("keep"); ok {
		t.Error("host still in memory")
	}
}

func TestHostPasswordValueGoesToKeyring(t *testing.T) {
	h := newHostEnv(t, nil, sshtest.WithPassword("hunter2"), sshtest.WithoutPublicKey())
	s := h.srv2
	req := core.HostRequest{
		Action: core.HostAdd, Alias: "pw", KnownHosts: s.KnownHostsFile(), PasswordValue: "hunter2",
		Address: s.Host(), Port: s.Port(), User: s.User(),
	}
	resp := h.mustHost(cliCaller, req)
	contains(t, resp.Text, "auth=password")
	got, _ := h.cfg.Host("pw")
	if got.Password != "keyring" {
		t.Errorf("Password = %q", got.Password)
	}
	if v, err := secret.Resolve("keyring", "pw", secret.KindPassword); err != nil || v != "hunter2" {
		t.Errorf("keyring value %q, %v", v, err)
	}
	yaml := fileText(t, h.path)
	contains(t, yaml, "password: keyring")
	if strings.Contains(yaml, "hunter2") || strings.Contains(resp.Text, "hunter2") {
		t.Error("secret leaked")
	}
	out := h.run(core.RunRequest{Host: "pw", Cmds: cmds("echo pw-ok")})
	contains(t, out.Text, "pw-ok")

	h.mustHost(cliCaller, core.HostRequest{Action: core.HostRm, Alias: "pw"})
	if _, err := secret.Resolve("keyring", "pw", secret.KindPassword); err == nil {
		t.Error("keyring secret survived rm")
	}
}

func TestHostRmKeepSecrets(t *testing.T) {
	h := newHostEnv(t, nil, sshtest.WithPassword("pw"), sshtest.WithoutPublicKey())
	s := h.srv2
	h.mustHost(cliCaller, core.HostRequest{Action: core.HostAdd, Alias: "pw", KnownHosts: s.KnownHostsFile(),
		PasswordValue: "pw", Address: s.Host(), Port: s.Port(), User: s.User()})
	h.mustHost(cliCaller, core.HostRequest{Action: core.HostRm, Alias: "pw", KeepSecrets: true})
	if v, err := secret.Resolve("keyring", "pw", secret.KindPassword); err != nil || v != "pw" {
		t.Errorf("secret not kept: %q %v", v, err)
	}
}

func TestHostAddRollsBackOnResolveError(t *testing.T) {
	h := newHostEnv(t, nil)
	// No password reference resolves and no key: Resolve fails after the
	// secret was stored, so the secret must be removed again.
	req := core.HostRequest{
		Action: core.HostAdd, Alias: "bad", Address: "127.0.0.1", KnownHosts: h.srv2.KnownHostsFile(),
		Password: "env:SSHMCP_TEST_MISSING_VAR", PassphraseValue: "pp",
	}
	_, err := h.host(cliCaller, req)
	wantErrCode(t, err, core.ErrBadRequest)
	if _, ok := h.cfg.Host("bad"); ok {
		t.Error("host kept after failed add")
	}
	if len(h.mem.M) != 0 {
		t.Errorf("keyring not rolled back: %v", h.mem.M)
	}
	if _, err := os.Stat(h.path); err == nil {
		t.Error("config file written")
	}

	// A failed replace restores the previous host and secret.
	h.mustHost(cliCaller, h.addReq("dyn"))
	bad := h.addReq("dyn")
	bad.Replace, bad.Password = true, "env:SSHMCP_TEST_MISSING_VAR"
	if _, err := h.host(cliCaller, bad); err == nil {
		t.Fatal("expected error")
	}
	prev, _ := h.cfg.Host("dyn")
	if prev.Password != "" || prev.Identity == "" {
		t.Errorf("previous host not restored: %+v", prev)
	}
}

func TestHostValidation(t *testing.T) {
	h := newHostEnv(t, nil)
	tests := []struct {
		name string
		mod  func(*core.HostRequest)
		want string
	}{
		{"bad alias", func(r *core.HostRequest) { r.Alias = "a b" }, "invalid host alias"},
		{"no address", func(r *core.HostRequest) { r.Address = "" }, "address or ssh_config required"},
		{"bad port", func(r *core.HostRequest) { r.Address = "h:99999" }, "invalid port"},
		{"plaintext ref", func(r *core.HostRequest) { r.Password = "hunter2" }, "invalid secret reference"},
		{"bad mode", func(r *core.HostRequest) { r.Mode = "root" }, "invalid mode"},
		{"bad action", func(r *core.HostRequest) { r.Action = "nope" }, "invalid host action"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := h.addReq("v")
			tc.mod(&req)
			_, err := h.host(cliCaller, req)
			wantErrCode(t, err, core.ErrBadRequest)
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q lacks %q", err, tc.want)
			}
		})
	}
}

func TestHostTrustRecordsHostKey(t *testing.T) {
	h := newHostEnv(t, nil)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	req := h.addReq("tr")
	req.KnownHosts, req.Trust = kh, true
	resp := h.mustHost(cliCaller, req)
	contains(t, resp.Text, "hostkey SHA256:")
	contains(t, fileText(t, kh), fmt.Sprintf("[127.0.0.1]:%d", h.srv2.Port()))
	out := h.run(core.RunRequest{Host: "tr", Cmds: cmds("echo trusted")})
	contains(t, out.Text, "trusted")

	// Trust failure (nothing listens) rolls the host back.
	dead := h.addReq("dead")
	dead.Address, dead.Trust, dead.KnownHosts = "127.0.0.1:1", true, filepath.Join(t.TempDir(), "kh2")
	_, err := h.host(cliCaller, dead)
	wantErrCode(t, err, core.ErrBadRequest)
	if _, ok := h.cfg.Host("dead"); ok {
		t.Error("untrusted host kept")
	}
}

func TestHostsListingShowsOrigin(t *testing.T) {
	h := newHostEnv(t, func(c *config.Config) { c.Agents.ManageHosts = true })
	h.mustHost(agentCaller, h.addReq("ag"))
	resp, _ := h.eng.Session(ctxT(t), core.Caller{}, core.SessionRequest{Action: "hosts"})
	var agentLine, testLine string
	for _, l := range strings.Split(resp.Text, "\n") {
		switch {
		case strings.HasPrefix(l, "ag "):
			agentLine = l
		case strings.HasPrefix(l, "test "):
			testLine = l
		}
	}
	contains(t, agentLine, "origin=agent")
	if strings.Contains(testLine, "origin") {
		t.Errorf("operator host line: %s", testLine)
	}
}
