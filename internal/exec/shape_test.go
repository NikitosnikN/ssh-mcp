package exec

import (
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func TestExpect(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Cmds: []core.Cmd{
		{Cmd: "echo active", Expect: &core.Expect{Contains: "active"}},
		{Cmd: "echo inactive", Expect: &core.Expect{Contains: "active", NotContains: "inactive"}},
		{Cmd: "exit 3", Expect: &core.Expect{Exit: intp(3)}},
		{Cmd: "exit 3"},
		{Cmd: `echo '{"ready":true}'`, Expect: &core.Expect{JQ: ".ready == true"}},
		{Cmd: `echo '{"ready":false}'`, Expect: &core.Expect{JQ: ".ready == true"}},
	}})
	wantStatus(t, res, "ok", "exit", "ok", "exit", "ok", "exit")
	contains(t, res.Cmds[1].Note, "expect failed")
	contains(t, res.Text, "expect failed")
	if res.OK != 3 || res.NFailed != 3 {
		t.Errorf("counts ok=%d failed=%d", res.OK, res.NFailed)
	}
}

func TestExpectRequestLevelAndOverride(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{
		Expect: &core.Expect{Contains: "yes"},
		Cmds: []core.Cmd{
			{Cmd: "echo yes"},
			{Cmd: "echo no"},
			{Cmd: "echo no", Expect: &core.Expect{Contains: "no"}}, // own expect wins
		},
	})
	wantStatus(t, res, "ok", "exit", "ok")
}

func TestExpectFailFast(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{OnError: core.OnErrorFailFast, Cmds: []core.Cmd{
		{Cmd: "echo a", Expect: &core.Expect{Contains: "zzz"}}, {Cmd: "echo b"},
	}})
	wantStatus(t, res, "exit", "skipped")
}

func TestQuiet(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Quiet: true, Expect: &core.Expect{Exit: intp(0)}, Cmds: cmds("echo a", "echo b", "echo c")})
	contains(t, res.Text, "3/3 ok")
	notContains(t, res.Text, "echo a", "\na\n")
	res = e.do(core.RunRequest{Quiet: true, Cmds: cmds("echo a", "echo oops; exit 2")})
	contains(t, res.Text, "1/2 ok", "exit=2", "oops")
	notContains(t, res.Text, "[1 echo a]")
}

func TestSinceLast(t *testing.T) {
	e := newEnv(t)
	f := e.srv.Root() + "/state.txt"
	run := func(content string) *Result {
		e.do(core.RunRequest{Cmds: cmds("printf '" + content + "' > state.txt")})
		return e.do(core.RunRequest{SinceLast: true, Cmds: cmds("cat state.txt")})
	}
	_ = f
	first := run("a\\nb\\nc\\n")
	contains(t, first.Cmds[0].Stdout, "a", "c") // no previous: full output
	same := run("a\\nb\\nc\\n")
	if same.Cmds[0].Stdout != "no changes" {
		t.Errorf("want no changes, got %q", same.Cmds[0].Stdout)
	}
	changed := run("a\\nB\\nc\\n")
	contains(t, changed.Cmds[0].Stdout, "-b", "+B")
}

func TestJQ(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Cmds: []core.Cmd{
		{Cmd: `echo '[{"n":"a","s":1},{"n":"b","s":0}]'`, JQ: ".[] | select(.s==1) | .n"},
		{Cmd: `echo 'not json'`, JQ: ".x"},
	}})
	if res.Cmds[0].Stdout != "a" {
		t.Errorf("jq: %q", res.Cmds[0].Stdout)
	}
	contains(t, res.Cmds[1].Note, "jq:")
}

func TestShapingAndRaw(t *testing.T) {
	e := newEnv(t)
	cmd := "printf 'x\\nx\\nx\\nx\\n'; printf '\\033[31mred\\033[0m\\n'; echo 'password=hunter2hunter2'"
	res := e.do(core.RunRequest{Cmds: cmds(cmd)})
	contains(t, res.Cmds[0].Stdout, "x (×4)", "red", "«redacted»")
	notContains(t, res.Cmds[0].Stdout, "\x1b", "hunter2")
	raw := e.do(core.RunRequest{Raw: true, Cmds: cmds("printf 'x\\nx\\nx\\n'")})
	notContains(t, raw.Cmds[0].Stdout, "×")
}

func TestIDInTag(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Cmds: []core.Cmd{{Cmd: "true", ID: "disk"}}})
	contains(t, res.Text, "[disk] ok")
}

func TestHeader(t *testing.T) {
	e := newEnv(t)
	res := e.do(core.RunRequest{Cmds: cmds("true")})
	if res.Header.Host != "test" || res.Header.Session != e.sess.ID || res.Header.TokEstimate == 0 {
		t.Errorf("%+v", res.Header)
	}
	contains(t, res.Text, "test "+e.sess.ID+" cwd=")
}

func TestConnectionError(t *testing.T) {
	e := newEnv(t)
	e.srv.RefuseConnections(true)
	e.run.Pool.Close()
	res := e.do(core.RunRequest{Cmds: cmds("echo hi")})
	wantStatus(t, res, "error")
	if !res.Failed {
		t.Error("Failed must be set")
	}
}
