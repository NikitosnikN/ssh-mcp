package exec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
)

func TestSequentialCwdTracking(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Cmds: cmds("mkdir -p sub && cd sub", "pwd", "cd /tmp && pwd")})
	wantStatus(t, res, "ok", "ok", "ok")
	sub := filepath.Join(e.srv.Root(), "sub")
	if got := strings.TrimSpace(res.Cmds[1].Stdout); got != sub && !strings.HasSuffix(got, "/sub") {
		t.Errorf("second pwd = %q, want %q", got, sub)
	}
	if e.sess.Cwd() == "" || !strings.HasSuffix(e.sess.Cwd(), "/tmp") && e.sess.Cwd() != "/private/tmp" && e.sess.Cwd() != "/tmp" {
		t.Errorf("session cwd = %q", e.sess.Cwd())
	}
	// The next call starts where the last one ended.
	res = e.do(core.RunRequest{Cmds: cmds("pwd")})
	if got := strings.TrimSpace(res.Cmds[0].Stdout); got != e.sess.Cwd() {
		t.Errorf("pwd = %q, session cwd %q", got, e.sess.Cwd())
	}
	notContains(t, res.Text, "SSHMCP", "\x1e")
	contains(t, res.Text, "cwd="+e.sess.Cwd())
}

func TestCwdOverrideNotPersisted(t *testing.T) {
	e := newEnv(t)
	e.do(core.RunRequest{Cmds: cmds("true")})
	before := e.sess.Cwd()
	res := e.do(core.RunRequest{Cwd: "/tmp", Cmds: cmds("pwd", "cd / && pwd")})
	wantStatus(t, res, "ok", "ok")
	if e.sess.Cwd() != before {
		t.Errorf("explicit cwd must not move the session: %q -> %q", before, e.sess.Cwd())
	}
}

func TestEnv(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Env: map[string]string{"FOO": "it's $x"}, Cmds: cmds(`printf %s "$FOO"`)})
	if res.Cmds[0].Stdout != "it's $x" {
		t.Errorf("stdout %q", res.Cmds[0].Stdout)
	}
	// Persisted in the session.
	res = e.do(core.RunRequest{Cmds: cmds(`printf %s "$FOO"`)})
	if res.Cmds[0].Stdout != "it's $x" {
		t.Errorf("env not persisted: %q", res.Cmds[0].Stdout)
	}
	if _, err := e.run.Run(ctxT(t), e.sess, core.RunRequest{Env: map[string]string{"A B": "1"}, Cmds: cmds("true")}, nil); err == nil {
		t.Error("invalid env name must be rejected")
	}
}

func TestExitCodesAndStderr(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Cmds: cmds("echo out; echo err >&2", "exit 3", "true")})
	wantStatus(t, res, "ok", "exit", "ok")
	if res.Cmds[1].Exit != 3 {
		t.Errorf("exit %d", res.Cmds[1].Exit)
	}
	if strings.TrimSpace(res.Cmds[0].Stderr) != "err" {
		t.Errorf("stderr %q", res.Cmds[0].Stderr)
	}
	if res.OK != 2 || res.NFailed != 1 || !res.Failed {
		t.Errorf("counts: %+v", res)
	}
	contains(t, res.Text, "[2 exit 3] exit=3", "stderr:")
}

func TestParallelOrdering(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Parallel: true, Cmds: cmds(
		"sleep 0.6; echo first", "echo second", "sleep 0.3; echo third", "echo fourth", "echo fifth")})
	wantStatus(t, res, "ok", "ok", "ok", "ok", "ok")
	for i, w := range []string{"first", "second", "third", "fourth", "fifth"} {
		if strings.TrimSpace(res.Cmds[i].Stdout) != w || res.Cmds[i].N != i+1 {
			t.Errorf("slot %d = %+v", i, res.Cmds[i])
		}
	}
}

func TestParallelDoesNotMoveCwd(t *testing.T) {
	e := newEnv(t)
	e.do(core.RunRequest{Cmds: cmds("true")})
	before := e.sess.Cwd()
	e.do(core.RunRequest{Parallel: true, Cmds: cmds("cd /tmp", "cd /")})
	if e.sess.Cwd() != before {
		t.Errorf("parallel batch moved cwd: %q -> %q", before, e.sess.Cwd())
	}
}

func TestFailFastSequential(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{OnError: core.OnErrorFailFast, Cmds: cmds("echo a", "false", "echo c", "echo d")})
	wantStatus(t, res, "ok", "exit", "skipped", "skipped")
	cont := e.do(core.RunRequest{OnError: core.OnErrorContinue, Cmds: cmds("echo a", "false", "echo c")})
	wantStatus(t, cont, "ok", "exit", "ok")
	if !res.Failed || cont.NFailed != 1 {
		t.Errorf("flags: %+v %+v", res, cont)
	}
}

func TestFailFastParallelCancelsOthers(t *testing.T) {
	e := newEnv(t)
	start := time.Now()
	res := e.do(core.RunRequest{Parallel: true, OnError: core.OnErrorFailFast,
		Cmds: cmds("sleep 10", "sleep 10", "sleep 0.3; exit 2")})
	if time.Since(start) > 8*time.Second {
		t.Errorf("did not cancel running commands: %v", time.Since(start))
	}
	wantStatus(t, res, "cancelled", "cancelled", "exit")
	contains(t, res.Cmds[0].Note, "fail_fast")
}

func TestParallelContinueWaitsForAll(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Parallel: true, Cmds: cmds("exit 1", "sleep 0.4; echo done")})
	wantStatus(t, res, "exit", "ok")
}

func TestParallelBounded(t *testing.T) {
	e := newEnv(t)
	e.run.Defaults.MaxParallel = 2
	dir := filepath.Join(e.srv.Root(), "par")
	_ = os.MkdirAll(dir, 0o755)
	script := `touch par/$$; sleep 0.4; n=$(ls par | wc -l); rm par/$$; echo $n`
	res := e.do(core.RunRequest{Parallel: true, Cmds: cmds(script, script, script, script, script, script)})
	for _, c := range res.Cmds {
		if n := strings.TrimSpace(c.Stdout); n != "1" && n != "2" {
			t.Errorf("more than 2 ran concurrently: %q", n)
		}
	}
}

func TestTimeouts(t *testing.T) {
	e := newEnv(t)
	start := time.Now()
	res := e.do(core.RunRequest{Timeout: "300ms", Cmds: []core.Cmd{
		{Cmd: "sleep 5"}, {Cmd: "sleep 0.7; echo late", Timeout: "3s"}, {Cmd: "echo fast"},
	}})
	wantStatus(t, res, "timeout", "ok", "ok")
	if time.Since(start) > 6*time.Second {
		t.Errorf("slow: %v", time.Since(start))
	}
	contains(t, res.Text, "[1 sleep 5] timeout 0.3")
}

func TestTotalTimeout(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{TotalTimeout: "700ms", Cmds: cmds("sleep 0.3", "sleep 10", "echo never")})
	wantStatus(t, res, "ok", "timeout", "skipped")
	contains(t, res.Cmds[1].Note, "total_timeout")
	par := e.do(core.RunRequest{Parallel: true, TotalTimeout: "500ms", Cmds: cmds("sleep 10", "sleep 10")})
	wantStatus(t, par, "timeout", "timeout")
}

func TestBadRequests(t *testing.T) {
	e := newEnv(t)
	for name, req := range map[string]core.RunRequest{
		"empty":      {},
		"empty cmd":  {Cmds: cmds("")},
		"bad time":   {Timeout: "soon", Cmds: cmds("true")},
		"bad cmd tm": {Cmds: []core.Cmd{{Cmd: "true", Timeout: "x"}}},
		"bad onerr":  {OnError: "explode", Cmds: cmds("true")},
	} {
		if _, err := e.run.Run(ctxT(t), e.sess, req, nil); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestCwdDeleted(t *testing.T) {
	e := newEnv(t)
	e.do(core.RunRequest{Cmds: cmds("mkdir -p gone && cd gone")})
	if !strings.HasSuffix(e.sess.Cwd(), "/gone") {
		t.Fatalf("cwd %q", e.sess.Cwd())
	}
	if err := os.RemoveAll(filepath.Join(e.srv.Root(), "gone")); err != nil {
		t.Fatal(err)
	}
	res := e.do(core.RunRequest{Cmds: cmds("echo hello")})
	wantStatus(t, res, "error")
	contains(t, res.Text, "cwd no longer exists")
	if res.Cmds[0].Stdout != "" {
		t.Errorf("command must not run: %q", res.Cmds[0].Stdout)
	}
	// Recoverable by setting a new cwd.
	res = e.do(core.RunRequest{Cwd: "/", Cmds: cmds("echo hello")})
	wantStatus(t, res, "ok")
}

func TestCommandExit201WithTrailerIsPlainExit(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Cmds: cmds("exit 201")})
	wantStatus(t, res, "exit")
	if res.Cmds[0].Exit != 201 {
		t.Errorf("exit %d", res.Cmds[0].Exit)
	}
}

func TestSandboxWrap(t *testing.T) {
	e := newEnv(t)
	var seen string
	res, err := e.run.Run(ctxT(t), e.sess, core.RunRequest{Cmds: cmds("echo hi")}, func(s string) string {
		seen = s
		return "bash -c " + session.Quote(s)
	})
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, res, "ok")
	contains(t, seen, "echo hi", "SSHMCP")
	if strings.TrimSpace(res.Cmds[0].Stdout) != "hi" {
		t.Errorf("%q", res.Cmds[0].Stdout)
	}
	if e.sess.Cwd() == "" {
		t.Error("trailer must survive the wrapper")
	}
}

func TestOutputStoredAndTruncated(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{MaxLines: 10, Cmds: cmds("seq 1 500")})
	c := res.Cmds[0]
	if c.OutID == "" {
		t.Fatalf("truncated output needs an out id:\n%s", res.Text)
	}
	contains(t, res.Text, "[out:"+c.OutID+"]", "omitted")
	o, err := e.run.Store.Get(c.OutID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := o.Stdout()
	if !strings.HasSuffix(string(b), "500\n") || o.StdoutLines != 500 {
		t.Errorf("stored output wrong: %d lines", o.StdoutLines)
	}
	if strings.Count(c.Stdout, "\n") > 10 {
		t.Errorf("shaped to %d lines", strings.Count(c.Stdout, "\n")+1)
	}
	short := e.do(core.RunRequest{Cmds: cmds("echo hi")})
	if short.Cmds[0].OutID != "" {
		t.Error("short output must not carry an out id")
	}
	_ = output.StatusOK
}

func TestBudgetTokens(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{BudgetTokens: 60, MaxLines: 500, Cmds: cmds("seq 1 400", "echo small")})
	if len(res.Cmds[0].Stdout) > 400 {
		t.Errorf("budget not applied: %d bytes", len(res.Cmds[0].Stdout))
	}
	if strings.TrimSpace(res.Cmds[1].Stdout) != "small" {
		t.Errorf("small output must stay intact: %q", res.Cmds[1].Stdout)
	}
	contains(t, res.Text, "[~tok")
}
