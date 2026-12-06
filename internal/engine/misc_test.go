package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func TestOutputQuery(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Defaults.Output.MaxLines = 10 })
	resp := e.run(core.RunRequest{Cmds: cmds("seq 1 100")})
	i := strings.Index(resp.Text, "[out:")
	if i < 0 {
		t.Fatalf("expected truncated output with an id:\n%s", resp.Text)
	}
	id := resp.Text[i+len("[out:") : i+strings.Index(resp.Text[i:], "]")]

	got, err := e.eng.Output(ctxT(t), core.Caller{}, core.OutputRequest{ID: id, Lines: "50-52"})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, got.Text, "50", "51", "52")
	got, err = e.eng.Output(ctxT(t), core.Caller{}, core.OutputRequest{ID: id, Grep: "^9[0-1]$"})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, got.Text, "90", "91")

	_, err = e.eng.Output(ctxT(t), core.Caller{}, core.OutputRequest{ID: "o9999"})
	wantErrCode(t, err, core.ErrNotFound)
	_, err = e.eng.Output(ctxT(t), core.Caller{}, core.OutputRequest{})
	wantErrCode(t, err, core.ErrBadRequest)
}

func TestOutputIsolatedByNamespace(t *testing.T) {
	e := newEnv(t, nil)
	a := core.Caller{Namespace: "a"}
	resp := e.runAs(a, core.RunRequest{Cmds: cmds("seq 1 200")})
	i := strings.Index(resp.Text, "[out:")
	if i < 0 {
		t.Fatalf("no out id:\n%s", resp.Text)
	}
	id := resp.Text[i+len("[out:") : i+strings.Index(resp.Text[i:], "]")]
	if _, err := e.eng.Output(ctxT(t), a, core.OutputRequest{ID: id, Lines: "1-2"}); err != nil {
		t.Fatalf("owner: %v", err)
	}
	_, err := e.eng.Output(ctxT(t), core.Caller{Namespace: "b"}, core.OutputRequest{ID: id})
	wantErrCode(t, err, core.ErrNotFound)
}

func TestBackgroundJobReadWaitKill(t *testing.T) {
	e := newEnv(t, nil)
	e.eng.runner.Jobs().Poll = 20 * time.Millisecond
	e.run(core.RunRequest{Background: true, Cmds: cmds("echo job-line; sleep 0.3; echo job-end")})

	resp, err := e.eng.Job(ctxT(t), core.Caller{}, core.JobRequest{Action: "wait", ID: "j1", Timeout: "10s"})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, resp.Text, "job-line", "job-end")

	list, err := e.eng.Job(ctxT(t), core.Caller{}, core.JobRequest{Action: "list"})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, list.Text, "j1", "done")

	resp, err = e.eng.Job(ctxT(t), core.Caller{}, core.JobRequest{Action: "read", ID: "j1"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(resp.Text, "job-line") {
		t.Errorf("read must return only new output:\n%s", resp.Text)
	}

	e.run(core.RunRequest{Background: true, Cmds: cmds("sleep 60")})
	if _, err = e.eng.Job(ctxT(t), core.Caller{}, core.JobRequest{Action: "kill", ID: "j2"}); err != nil {
		t.Fatal(err)
	}
	_, err = e.eng.Job(ctxT(t), core.Caller{}, core.JobRequest{Action: "read", ID: "j99"})
	wantErrCode(t, err, core.ErrNotFound)
	_, err = e.eng.Job(ctxT(t), core.Caller{}, core.JobRequest{Action: "dance"})
	wantErrCode(t, err, core.ErrBadRequest)
	_, err = e.eng.Job(ctxT(t), core.Caller{}, core.JobRequest{Action: "wait", ID: "j1", Timeout: "soon"})
	wantErrCode(t, err, core.ErrBadRequest)
}

func TestOverviewReturnsText(t *testing.T) {
	e := newEnv(t, nil)
	resp, err := e.eng.Overview(ctxT(t), core.Caller{}, core.OverviewRequest{})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, resp.Text, "test s")
	if len(strings.Split(resp.Text, "\n")) < 2 {
		t.Errorf("overview too short: %q", resp.Text)
	}
	// Second call within the TTL is served from the cache: no new exec.
	n := e.srv.ExecCount()
	if _, err = e.eng.Overview(ctxT(t), core.Caller{}, core.OverviewRequest{Host: "test"}); err != nil {
		t.Fatal(err)
	}
	if e.srv.ExecCount() != n {
		t.Error("overview was not cached")
	}
}

func TestSessionOpenListCloseSet(t *testing.T) {
	e := newEnv(t, nil)
	ctx, c := ctxT(t), core.Caller{}
	resp, err := e.eng.Session(ctx, c, core.SessionRequest{Action: "open", Host: "test", Mode: core.ModeReadonly, Cwd: "/tmp", Env: map[string]string{"A": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	sid := e.eng.mgr.List()[0].ID
	contains(t, resp.Text, "opened "+sid+" test readonly", "cwd=/tmp")

	list, _ := e.eng.Session(ctx, c, core.SessionRequest{Action: "list"})
	contains(t, list.Text, sid+" test readonly")

	set, err := e.eng.Session(ctx, c, core.SessionRequest{Action: "set", Session: sid, Mode: core.ModeStandard, Cwd: "/var"})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, set.Text, sid+" test standard", "cwd=/var")
	if _, err = e.eng.Session(ctx, c, core.SessionRequest{Action: "set", Session: sid}); err == nil {
		t.Error("empty set must fail")
	}

	if _, err = e.eng.Session(ctx, c, core.SessionRequest{Action: "close", Session: sid}); err != nil {
		t.Fatal(err)
	}
	list, _ = e.eng.Session(ctx, c, core.SessionRequest{Action: "list"})
	if list.Text != "no sessions" {
		t.Errorf("list after close: %q", list.Text)
	}
	_, err = e.eng.Session(ctx, c, core.SessionRequest{Action: "close", Session: sid})
	wantErrCode(t, err, core.ErrNotFound)
	_, err = e.eng.Session(ctx, c, core.SessionRequest{Action: "fly"})
	wantErrCode(t, err, core.ErrBadRequest)
}

func TestSessionMaxModeAndHostCeiling(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	_, err := e.eng.Session(ctx, core.Caller{MaxMode: core.ModeReadonly}, core.SessionRequest{Action: "open", Host: "test", Mode: core.ModeStandard})
	wantErrCode(t, err, core.ErrForbidden)
	// full is above the default host ceiling (standard).
	_, err = e.eng.Session(ctx, core.Caller{}, core.SessionRequest{Action: "open", Host: "test", Mode: core.ModeFull})
	wantErrCode(t, err, core.ErrForbidden)
}

func TestSessionNamespaceIsolation(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	a, b := core.Caller{Namespace: "a"}, core.Caller{Namespace: "b"}
	if _, err := e.eng.Session(ctx, a, core.SessionRequest{Action: "open", Host: "test"}); err != nil {
		t.Fatal(err)
	}
	aSid := e.eng.mgr.List()[0].ID
	list, _ := e.eng.Session(ctx, b, core.SessionRequest{Action: "list"})
	if list.Text != "no sessions" {
		t.Errorf("b sees a's sessions: %q", list.Text)
	}
	_, err := e.eng.Run(ctx, b, core.RunRequest{Session: aSid, Cmds: cmds("id")})
	wantErrCode(t, err, core.ErrNotFound)
	// Each namespace gets its own implicit session.
	ra := e.runAs(a, core.RunRequest{Host: "test", Cmds: cmds("echo x")})
	rb := e.runAs(b, core.RunRequest{Host: "test", Cmds: cmds("echo x")})
	if strings.Contains(ra.Text, "test "+aSid+" ") && strings.Contains(rb.Text, "test "+aSid+" ") {
		t.Errorf("namespaces share a session:\n%s\n%s", ra.Text, rb.Text)
	}
}

func TestHosts(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.Hosts["prod"] = config.Host{Address: "prod.example.com", Port: 2222, User: "ops", Mode: core.ModeReadonly, MaxMode: core.ModeReadonly}
	})
	resp, _ := e.eng.Session(ctxT(t), core.Caller{}, core.SessionRequest{Action: "hosts"})
	contains(t, resp.Text, "prod ops@prod.example.com:2222 mode=readonly max=readonly", "test tester@127.0.0.1:")
	resp, _ = e.eng.Session(ctxT(t), core.Caller{Hosts: []string{"prod"}}, core.SessionRequest{Action: "hosts"})
	if strings.Contains(resp.Text, "test ") {
		t.Errorf("hosts not filtered:\n%s", resp.Text)
	}
}

func TestPolicyCheckAndShow(t *testing.T) {
	e := newEnv(t, nil)
	ctx, c := ctxT(t), core.Caller{}
	resp, err := e.eng.Policy(ctx, c, core.PolicyRequest{Cmd: "write x"})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, resp.Text, "deny: writes files; use read")
	resp, _ = e.eng.Policy(ctx, c, core.PolicyRequest{Cmd: "ls", Mode: core.ModeStandard})
	if resp.Text != "allow" {
		t.Errorf("allow: %q", resp.Text)
	}
	resp, _ = e.eng.Policy(ctx, c, core.PolicyRequest{Cmd: "risky", Mode: core.ModeStandard})
	contains(t, resp.Text, "confirm: risky command")
	resp, _ = e.eng.Policy(ctx, c, core.PolicyRequest{Action: "show", Category: "net"})
	if resp.Text != "rules:net" {
		t.Errorf("show: %q", resp.Text)
	}
	_, err = e.eng.Policy(ctx, c, core.PolicyRequest{})
	wantErrCode(t, err, core.ErrBadRequest)
	_, err = e.eng.Policy(ctx, c, core.PolicyRequest{Cmd: "ls", Mode: "weird"})
	wantErrCode(t, err, core.ErrBadRequest)
}

func TestDefaultGuard(t *testing.T) {
	srv := sshtest.New(t)
	cfg := config.Default()
	cfg.Hosts = map[string]config.Host{"test": srv.ConfigHost()}
	cfg.Defaults.Storage.Dir = t.TempDir()
	cfg.Audit.File = ""
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	resp, err := eng.Run(ctxT(t), core.Caller{}, core.RunRequest{Cmds: cmds("echo std")})
	if err != nil || !strings.Contains(resp.Text, "std") {
		t.Fatalf("standard must be allowed: %v %v", resp, err)
	}
	resp, err = eng.Run(ctxT(t), core.Caller{}, core.RunRequest{Readonly: true, Cmds: cmds("echo ro")})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.IsError || !strings.Contains(resp.Text, "policy unavailable") {
		t.Errorf("readonly must fail closed:\n%s", resp.Text)
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	e := newEnv(t, nil)
	e.run(core.RunRequest{Cmds: cmds("echo x")})
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.eng.Close(); err != nil {
		t.Fatal(err)
	}
}
