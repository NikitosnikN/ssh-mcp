package exec

import (
	"context"
	"os"
	osexec "os/exec"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

type env struct {
	t    *testing.T
	srv  *sshtest.Server
	pool *sshpool.Pool
	mgr  *session.Manager
	run  *Runner
	sess *session.Session
}

func ctxT(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func newEnv(t *testing.T, srvOpts ...sshtest.Option) *env {
	t.Helper()
	srv := sshtest.New(t, srvOpts...)
	cfg := config.Default()
	cfg.Hosts = map[string]config.Host{"test": srv.ConfigHost()}
	cfg.Defaults.CommandTimeout = config.Duration(20 * time.Second)
	cfg.Defaults.MaxParallel = 4
	pool := sshpool.New(sshpool.Options{
		KeepAlive: -1, ConnectTimeout: 5 * time.Second,
		KillGrace: 300 * time.Millisecond, RetryBackoff: 10 * time.Millisecond,
	})
	t.Cleanup(func() { _ = pool.Close() })
	store, err := output.NewStore(t.TempDir(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	mgr := session.New(cfg, pool, store, func(alias string) (*sshpool.Target, error) {
		return sshpool.Resolver{}.Resolve(alias, cfg.Hosts[alias])
	})
	r := &Runner{Pool: pool, Store: store, Defaults: cfg.Defaults}
	r.Jobs().Poll = 20 * time.Millisecond
	mgr.OnClose(r.Jobs().CloseSession)
	t.Cleanup(func() { _ = mgr.Shutdown() })
	sess, err := mgr.Open("test", session.Opts{})
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, srv: srv, pool: pool, mgr: mgr, run: r, sess: sess}
}

func cmds(cs ...string) []core.Cmd {
	out := make([]core.Cmd, len(cs))
	for i, c := range cs {
		out[i] = core.Cmd{Cmd: c}
	}
	return out
}

func (e *env) do(req core.RunRequest) *Result {
	e.t.Helper()
	res, err := e.run.Run(ctxT(e.t), e.sess, req, nil)
	if err != nil {
		e.t.Fatalf("Run: %v", err)
	}
	return res
}

func intp(i int) *int { return &i }

func wantStatus(t *testing.T, res *Result, want ...string) {
	t.Helper()
	if len(res.Cmds) != len(want) {
		t.Fatalf("got %d results, want %d\n%s", len(res.Cmds), len(want), res.Text)
	}
	for i, w := range want {
		if res.Cmds[i].Status != w {
			t.Errorf("cmd %d: status %q, want %q\n%s", i+1, res.Cmds[i].Status, w, res.Text)
		}
	}
}

func contains(t *testing.T, text string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(text, s) {
			t.Errorf("missing %q in:\n%s", s, text)
		}
	}
}

func notContains(t *testing.T, text string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if strings.Contains(text, s) {
			t.Errorf("unexpected %q in:\n%s", s, text)
		}
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// exec1 runs a local shell command and returns its error.
func exec1(cmd string) error { return osexec.Command("sh", "-c", cmd).Run() }
