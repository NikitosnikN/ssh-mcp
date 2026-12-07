//go:build live

package livetest

import (
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
)

func TestLiveSessionState(t *testing.T) {
	e := newEnv(t)
	s := e.open(session.Opts{Cwd: e.tmp})
	res := e.do(s, core.RunRequest{Cmds: cmds("pwd", "mkdir -p a/b && cd a/b", "pwd", "export FOO=bar", "echo foo=$FOO")}, nil)
	if res.Failed {
		t.Fatalf("failed: %s", status(res))
	}
	contains(t, res.Cmds[2].Stdout, e.tmp+"/a/b")
	if got := s.Cwd(); got != e.tmp+"/a/b" {
		t.Errorf("session cwd = %q", got)
	}
	// export inside a command does not persist (each command is its own
	// channel); env must be set through the session.
	notContains(t, res.Cmds[4].Stdout, "foo=bar")
	e.do(s, core.RunRequest{Env: map[string]string{"FOO": "baz"}, Cmds: cmds("true")}, nil)
	res = e.do(s, core.RunRequest{Cmds: cmds("echo foo=$FOO; pwd")}, nil)
	contains(t, res.Cmds[0].Stdout, "foo=baz")
	contains(t, res.Cmds[0].Stdout, e.tmp+"/a/b")

	// cwd removed under the session -> exit 201 handling, not a hang.
	e.sh("rm -rf -- " + session.Quote(e.tmp+"/a"))
	res = e.do(s, core.RunRequest{Cmds: cmds("pwd")}, nil)
	t.Logf("after cwd removal: %s note=%q", status(res), res.Cmds[0].Note)
}

func TestLiveBatchSemantics(t *testing.T) {
	e := newEnv(t)
	s := e.open(session.Opts{Cwd: e.tmp})

	res := e.do(s, core.RunRequest{Cmds: cmds("echo a", "false", "echo c")}, nil)
	if got := status(res); got != "ok exit ok" {
		t.Errorf("continue: %s", got)
	}
	res = e.do(s, core.RunRequest{OnError: core.OnErrorFailFast, Cmds: cmds("echo a", "false", "echo c")}, nil)
	if got := status(res); got != "ok exit skipped" {
		t.Errorf("fail_fast: %s", got)
	}

	start := time.Now()
	res = e.do(s, core.RunRequest{Parallel: true, Cmds: cmds("sleep 1; echo 1", "sleep 1; echo 2", "sleep 1; echo 3", "sleep 1; echo 4")}, nil)
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Errorf("parallel took %v", d)
	}
	if res.Failed {
		t.Errorf("parallel: %s", status(res))
	}

	// Parallel fail_fast cancels the slow sibling.
	start = time.Now()
	res = e.do(s, core.RunRequest{Parallel: true, OnError: core.OnErrorFailFast, Cmds: cmds("sleep 20; echo late", "sleep 0.3; exit 3")}, nil)
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("parallel fail_fast took %v", d)
	}
	t.Logf("parallel fail_fast: %s", status(res))
}

func TestLiveManyParallelChannels(t *testing.T) {
	e := newEnv(t)
	s := e.open(session.Opts{})
	var cs []string
	for i := 0; i < 24; i++ {
		cs = append(cs, "sleep 0.5; echo n$((1+1))")
	}
	start := time.Now()
	res := e.do(s, core.RunRequest{Parallel: true, Quiet: true, Cmds: cmds(cs...)}, nil)
	if res.Failed || res.OK != 24 {
		t.Errorf("24 parallel: ok=%d %s", res.OK, status(res))
	}
	t.Logf("24 parallel took %v, stats %+v", time.Since(start), e.pool.Stats())
}

func TestLiveTimeoutKillsRemote(t *testing.T) {
	e := newEnv(t)
	s := e.open(session.Opts{Cwd: e.tmp})
	marker := "sshmcp_to_" + strings.TrimPrefix(e.tmp, "/var/tmp/sshmcp-live-")
	start := time.Now()
	res := e.do(s, core.RunRequest{Timeout: "2s", Cmds: cmds("sleep 300 # " + marker)}, nil)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("timeout took %v", d)
	}
	if res.Cmds[0].Status != "timeout" {
		t.Errorf("status = %s", res.Cmds[0].Status)
	}
	time.Sleep(3 * time.Second)
	left := e.sh("pgrep -af " + marker + " | grep -v pgrep || true")
	if strings.TrimSpace(left) != "" {
		t.Errorf("remote process survived timeout:\n%s", left)
	}
}

func TestLiveDangerousRmOnScratch(t *testing.T) {
	e := newEnv(t)
	s := e.open(session.Opts{Cwd: e.tmp})
	res := e.do(s, core.RunRequest{OnError: core.OnErrorFailFast, Cmds: cmds(
		"mkdir -p victim/sub && for i in 1 2 3; do echo x > victim/sub/f$i; done",
		"ls -R victim | wc -l",
		"rm -rf victim",
		"test ! -e victim && echo gone",
	)}, nil)
	if res.Failed {
		t.Fatalf("rm flow: %s", status(res))
	}
	contains(t, res.Cmds[3].Stdout, "gone")
}

func TestLiveExpectQuietSinceLast(t *testing.T) {
	e := newEnv(t)
	s := e.open(session.Opts{Cwd: e.tmp})
	zero := 0
	res := e.do(s, core.RunRequest{Quiet: true, Expect: &core.Expect{Exit: &zero}, Cmds: cmds("true", "systemctl is-system-running || true", "test -d /etc")}, nil)
	contains(t, res.Text, "3/3 ok")

	res = e.do(s, core.RunRequest{Cmds: []core.Cmd{{Cmd: "cat /etc/os-release", Expect: &core.Expect{Contains: "Ubuntu"}}, {Cmd: "echo hi", Expect: &core.Expect{Contains: "nope"}}}}, nil)
	if got := status(res); !strings.HasPrefix(got, "ok ") || res.NFailed != 1 {
		t.Errorf("expect: %s nfailed=%d", got, res.NFailed)
	}

	e.sh("printf 'a\\nb\\nc\\n' > " + e.tmp + "/f")
	e.do(s, core.RunRequest{SinceLast: true, Cmds: cmds("cat f")}, nil)
	e.sh("printf 'a\\nB\\nc\\nd\\n' > " + e.tmp + "/f")
	res = e.do(s, core.RunRequest{SinceLast: true, Cmds: cmds("cat f")}, nil)
	contains(t, res.Text, "+B")
	contains(t, res.Text, "-b")
	res = e.do(s, core.RunRequest{SinceLast: true, Cmds: cmds("cat f")}, nil)
	contains(t, res.Text, "no changes")
}
