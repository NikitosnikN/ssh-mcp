package engine

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

// fakeGuard decides by substring: "deny" and "risky" in a command.
type fakeGuard struct {
	mu    sync.Mutex
	calls []string
	// sandboxSeen records the sandbox flag of the last readonly check.
	sandboxSeen bool
}

func (g *fakeGuard) Check(cmd, mode string, sandbox bool) GuardDecision {
	g.mu.Lock()
	g.calls = append(g.calls, mode+":"+cmd)
	if mode == core.ModeReadonly {
		g.sandboxSeen = sandbox
	}
	g.mu.Unlock()
	switch {
	case mode == core.ModeReadonly && strings.Contains(cmd, "write"):
		return GuardDecision{Verdict: Deny, Reason: "writes files", Suggestion: "use read", Cmd: cmd, Rule: "no-write"}
	case mode == core.ModeStandard && strings.Contains(cmd, "risky"):
		return GuardDecision{Verdict: Confirm, Reason: "risky command", Cmd: cmd, Rule: "risky"}
	case strings.Contains(cmd, "hardstop"):
		return GuardDecision{Verdict: Deny, Reason: "never", Cmd: cmd}
	}
	return GuardDecision{}
}

func (g *fakeGuard) Show(cat string) string { return "rules:" + cat }

type env struct {
	t     *testing.T
	srv   *sshtest.Server
	eng   *Engine
	guard *fakeGuard
	cfg   *config.Config
}

func ctxT(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// newEnv starts an sshtest server and an engine with one host "test".
func newEnv(t *testing.T, tweak func(*config.Config), srvOpts ...sshtest.Option) *env {
	t.Helper()
	srv := sshtest.New(t, srvOpts...)
	cfg := config.Default()
	cfg.Hosts = map[string]config.Host{"test": srv.ConfigHost()}
	cfg.Defaults.Storage.Dir = t.TempDir()
	cfg.Defaults.CommandTimeout = config.Duration(20 * time.Second)
	cfg.Audit.File = ""
	if tweak != nil {
		tweak(cfg)
	}
	g := &fakeGuard{}
	pool := sshpool.New(sshpool.Options{
		KeepAlive: -1, ConnectTimeout: 5 * time.Second,
		KillGrace: 300 * time.Millisecond, RetryBackoff: 10 * time.Millisecond,
	})
	t.Cleanup(func() { _ = pool.Close() })
	eng, err := New(cfg, WithGuard(g), WithPool(pool), WithResolve(func(alias string) (*sshpool.Target, error) {
		h, _ := cfg.Host(alias)
		return sshpool.Resolver{}.Resolve(alias, h)
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	// The emulator runs real bash on this machine: keep remote job dirs
	// private to the test instead of the shared /tmp.
	eng.runner.Jobs().RemoteBase = t.TempDir()
	return &env{t: t, srv: srv, eng: eng, guard: g, cfg: cfg}
}

func cmds(cs ...string) []core.Cmd {
	out := make([]core.Cmd, len(cs))
	for i, c := range cs {
		out[i] = core.Cmd{Cmd: c}
	}
	return out
}

func (e *env) run(req core.RunRequest) *core.Response {
	e.t.Helper()
	return e.runAs(core.Caller{}, req)
}

func (e *env) runAs(c core.Caller, req core.RunRequest) *core.Response {
	e.t.Helper()
	resp, err := e.eng.Run(ctxT(e.t), c, req)
	if err != nil {
		e.t.Fatalf("Run: %v", err)
	}
	return resp
}

func wantErrCode(t *testing.T, err error, code string) {
	t.Helper()
	ce, ok := err.(*core.Error)
	if !ok || ce.Code != code {
		t.Fatalf("error %v (%T), want code %s", err, err, code)
	}
}

func contains(t *testing.T, text string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(text, s) {
			t.Errorf("text lacks %q:\n%s", s, text)
		}
	}
}
