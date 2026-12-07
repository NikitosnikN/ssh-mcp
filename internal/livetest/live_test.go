//go:build live

// Package livetest runs end-to-end checks against a real SSH host.
//
//	SSH_MCP_LIVE_HOST=root@1.2.3.4 SSH_MCP_LIVE_KEY=~/.ssh/id_ed25519 \
//	  go test -tags live -v ./internal/livetest
//
// Everything the tests create on the host lives below a fresh temporary
// directory that is removed at the end.
package livetest

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/exec"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

type env struct {
	t     *testing.T
	cfg   *config.Config
	pool  *sshpool.Pool
	store *output.Store
	mgr   *session.Manager
	run   *exec.Runner
	tgt   *sshpool.Target
	tmp   string // remote scratch dir
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func newEnv(t *testing.T) *env {
	t.Helper()
	spec := os.Getenv("SSH_MCP_LIVE_HOST")
	if spec == "" {
		t.Skip("SSH_MCP_LIVE_HOST not set")
	}
	user, addr, ok := strings.Cut(spec, "@")
	if !ok {
		user, addr = "root", spec
	}
	h := config.Host{Address: addr, User: user, Identity: config.ExpandHome(os.Getenv("SSH_MCP_LIVE_KEY"))}
	cfg := config.Default()
	cfg.Hosts = map[string]config.Host{"live": h}
	cfg.Defaults.CommandTimeout = config.Duration(30 * time.Second)

	pool := sshpool.New(sshpool.Options{KillGrace: 500 * time.Millisecond})
	t.Cleanup(func() { _ = pool.Close() })
	store, err := output.NewStore(t.TempDir(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(alias string) (*sshpool.Target, error) { return sshpool.Resolve(alias, cfg.Hosts[alias]) }
	tgt, err := resolve("live")
	if err != nil {
		t.Fatal(err)
	}
	mgr := session.New(cfg, pool, store, resolve)
	r := &exec.Runner{Pool: pool, Store: store, Defaults: cfg.Defaults}
	mgr.OnClose(r.Jobs().CloseSession)
	t.Cleanup(func() { _ = mgr.Shutdown() })

	e := &env{t: t, cfg: cfg, pool: pool, store: store, mgr: mgr, run: r, tgt: tgt}
	// /var/tmp, not /tmp: the bwrap wrapper mounts a fresh tmpfs over /tmp.
	e.tmp = strings.TrimSpace(e.sh("mktemp -d /var/tmp/sshmcp-live-XXXXXX"))
	if !strings.HasPrefix(e.tmp, "/var/tmp/sshmcp-live-") {
		t.Fatalf("mktemp: %q", e.tmp)
	}
	t.Cleanup(func() { e.sh("rm -rf -- " + session.Quote(e.tmp)) })
	return e
}

// sh runs a raw command through the pool (no session, no shaping).
func (e *env) sh(cmd string) string {
	e.t.Helper()
	var out, errb bytes.Buffer
	res, err := e.pool.Exec(ctxT(e.t, 30*time.Second), e.tgt, sshpool.ExecRequest{Cmd: cmd, Stdout: &out, Stderr: &errb})
	if err != nil {
		e.t.Fatalf("exec %q: %v", cmd, err)
	}
	if res.Exit != 0 {
		e.t.Logf("exec %q exit=%d stderr=%s", cmd, res.Exit, errb.String())
	}
	return out.String()
}

func (e *env) open(o session.Opts) *session.Session {
	e.t.Helper()
	s, err := e.mgr.Open("live", o)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) do(s *session.Session, req core.RunRequest, wrap func(string) string) *exec.Result {
	e.t.Helper()
	res, err := e.run.Run(ctxT(e.t, 2*time.Minute), s, req, wrap)
	if err != nil {
		e.t.Fatalf("Run: %v", err)
	}
	e.t.Logf("\n%s", res.Text)
	return res
}

func cmds(cs ...string) []core.Cmd {
	out := make([]core.Cmd, len(cs))
	for i, c := range cs {
		out[i] = core.Cmd{Cmd: c}
	}
	return out
}

func status(res *exec.Result) string {
	var b strings.Builder
	for _, c := range res.Cmds {
		fmt.Fprintf(&b, "%s ", c.Status)
	}
	return strings.TrimSpace(b.String())
}

func contains(t *testing.T, s, sub string) {
	t.Helper()
	if !strings.Contains(s, sub) {
		t.Errorf("missing %q in:\n%s", sub, s)
	}
}

func notContains(t *testing.T, s, sub string) {
	t.Helper()
	if strings.Contains(s, sub) {
		t.Errorf("unexpected %q in:\n%s", sub, s)
	}
}

// bwrapWrap mirrors the readonly sandbox wrapper from docs/design.md §6.4.
func bwrapWrap(script string) string {
	return "bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /dev/shm" +
		" $([ -d /run/user ] && echo --tmpfs /run/user)" +
		" --setenv TMPDIR /dev/shm --die-with-parent -- bash -c " + session.Quote(script)
}
