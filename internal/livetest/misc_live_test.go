//go:build live

package livetest

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/exec"
	"github.com/NikitosnikN/ssh-mcp/internal/facts"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sftpfs"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

func TestLiveShapingAndOutputStore(t *testing.T) {
	e := newEnv(t)
	s := e.open(session.Opts{Cwd: e.tmp})
	res := e.do(s, core.RunRequest{Cmds: cmds(
		"seq 1 20000",
		"for i in $(seq 50); do echo same line; done",
		"printf '\\033[31mred\\033[0m\\n'",
		"echo password=hunter2 token: abcdef1234567890abcdef",
		"journalctl -n 300 --no-pager",
		"ss -tlnp",
		"docker ps 2>/dev/null || ps aux",
		"df -h",
	)}, nil)
	for _, c := range res.Cmds {
		raw := 0
		if c.OutID != "" {
			if o, err := e.store.Get(c.OutID); err == nil {
				raw = int(o.StdoutBytes)
			}
		}
		t.Logf("%-45.45s status=%s shaped=%dB raw=%dB out=%s", c.Cmd, c.Status, len(c.Stdout), raw, c.OutID)
	}
	seq := res.Cmds[0]
	if seq.OutID == "" || !strings.Contains(seq.Stdout, "lines omitted") {
		t.Fatalf("seq not truncated: out=%q", seq.OutID)
	}
	contains(t, res.Cmds[1].Stdout, "×")
	notContains(t, res.Cmds[2].Stdout, "\033")
	notContains(t, res.Cmds[3].Stdout, "hunter2")
	if len(res.Text) > 24*1024+2048 {
		t.Errorf("call text %d bytes exceeds total budget", len(res.Text))
	}
	t.Logf("total rendered %d bytes ≈ %d tokens", len(res.Text), output.EstimateTokens(res.Text))

	o, err := e.store.Get(seq.OutID)
	if err != nil {
		t.Fatal(err)
	}
	q, err := output.Query(o, core.OutputRequest{ID: seq.OutID, Grep: "^1999[0-9]$"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, q, "19999:19999")
	q, _ = output.Query(o, core.OutputRequest{ID: seq.OutID, Lines: "10000-10002"}, 0)
	contains(t, q, "10001")

	res = e.do(s, core.RunRequest{Cmds: []core.Cmd{{Cmd: "ip -j addr", JQ: ".[].ifname"}}}, nil)
	contains(t, res.Cmds[0].Stdout, "lo")
}

func TestLiveJobs(t *testing.T) {
	e := newEnv(t)
	s := e.open(session.Opts{Cwd: e.tmp})
	res := e.do(s, core.RunRequest{Background: true, Cmds: cmds("for i in 1 2 3; do echo tick$i; sleep 1; done; echo err >&2; exit 4")}, nil)
	id := strings.Fields(res.Cmds[0].Note)[1]
	jobs := e.run.Jobs()
	time.Sleep(1200 * time.Millisecond)
	r1, err := jobs.Read(ctxT(t, 30*time.Second), id)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("read1: %s", r1.Text)
	r2, err := jobs.Wait(ctxT(t, 30*time.Second), id, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("wait: %s", r2.Text)
	if r2.Status != exec.JobDone || r2.Exit != 4 {
		t.Errorf("wait: status=%s exit=%d", r2.Status, r2.Exit)
	}
	if strings.Count(r1.Stdout+r2.Stdout, "tick1") != 1 {
		t.Errorf("tick1 not delivered exactly once")
	}
	rt := "/tmp/ssh-mcp-" + s.ID
	contains(t, e.sh("ls -ld "+rt+" && ls "+rt+"/jobs"), id)

	// Detached job survives connection drop, and kill works.
	res = e.do(s, core.RunRequest{Background: true, Cmds: cmds("sleep 120")}, nil)
	id2 := strings.Fields(res.Cmds[0].Note)[1]
	if err := jobs.Kill(ctxT(t, 30*time.Second), id2); err != nil {
		t.Fatal(err)
	}
	r3, _ := jobs.Read(ctxT(t, 30*time.Second), id2)
	t.Logf("after kill: %s", r3.Text)

	if err := e.mgr.Close(s.ID); err != nil {
		t.Fatal(err)
	}
	if out := e.sh("test -e " + rt + " && echo present || echo removed"); !strings.Contains(out, "removed") {
		t.Errorf("remote runtime dir not removed on close")
	}
}

func TestLiveReadonlyBwrap(t *testing.T) {
	e := newEnv(t)
	if strings.TrimSpace(e.sh("bwrap --ro-bind / / --dev /dev --proc /proc true && echo ok")) != "ok" {
		t.Skip("bwrap unusable on host")
	}
	s := e.open(session.Opts{Cwd: e.tmp, Mode: core.ModeReadonly})
	res := e.do(s, core.RunRequest{Cmds: cmds(
		"cat /etc/hostname",
		"echo x > "+e.tmp+"/should-fail",
		"rm -rf "+e.tmp,
		`echo tmp-ok > "$TMPDIR/x" && cat "$TMPDIR/x"`,
		"curl -sS -o /dev/null -w '%{http_code}' https://example.com || true",
		"pwd",
	)}, bwrapWrap)
	t.Logf("statuses: %s", status(res))
	if res.Cmds[0].Status != "ok" {
		t.Errorf("read failed under bwrap")
	}
	if res.Cmds[1].Status == "ok" || res.Cmds[2].Status == "ok" {
		t.Errorf("write succeeded under bwrap")
	}
	contains(t, res.Cmds[3].Stdout, "tmp-ok")
	if out := e.sh("test -d " + e.tmp + " && echo alive"); !strings.Contains(out, "alive") {
		t.Fatal("scratch dir was deleted through the readonly sandbox!")
	}
	if strings.TrimSpace(e.sh("ls /dev/shm/x 2>/dev/null || echo none")) != "none" {
		t.Errorf("sandbox $TMPDIR leaked to host")
	}
	if s.Cwd() != e.tmp {
		t.Errorf("cwd tracking under bwrap: %q", s.Cwd())
	}
}

type poolExec struct {
	p *sshpool.Pool
	t *sshpool.Target
}

func (x poolExec) Exec(ctx context.Context, cmd string, stdout, stderr io.Writer) (int, error) {
	r, err := x.p.Exec(ctx, x.t, sshpool.ExecRequest{Cmd: cmd, Stdout: stdout, Stderr: stderr})
	return r.Exit, err
}

func TestLiveFacts(t *testing.T) {
	e := newEnv(t)
	start := time.Now()
	f, err := facts.Collect(ctxT(t, time.Minute), poolExec{e.pool, e.tgt})
	if err != nil {
		t.Fatal(err)
	}
	txt := f.Render()
	t.Logf("overview in %v, %d bytes ≈ %d tokens:\n%s", time.Since(start), len(txt), output.EstimateTokens(txt), txt)
	contains(t, txt, "Ubuntu")
}

func TestLiveSFTP(t *testing.T) {
	e := newEnv(t)
	c, err := e.pool.SFTP(ctxT(t, 30*time.Second), e.tgt)
	if err != nil {
		t.Fatal(err)
	}
	fs := &sftpfs.FS{C: c, Cwd: e.tmp}
	if _, err := fs.Write("conf.ini", "a=1\nb=2\nc=3\n", 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Patch("conf.ini", "b=2", "b=20"); err != nil {
		t.Fatal(err)
	}
	got, err := fs.Read("conf.ini", "2-3")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("read:\n%s", got)
	contains(t, got, "b=20")
	if _, err := fs.Patch("conf.ini", "zzz", "y"); err == nil {
		t.Error("patch of missing text succeeded")
	}
	ls, _ := fs.Ls(".")
	st, _ := fs.Stat([]string{"conf.ini", "/etc/passwd", "nope"})
	t.Logf("ls:\n%s\nstat:\n%s", ls, st)
	contains(t, e.sh("stat -c %a "+e.tmp+"/conf.ini"), "640")
	if _, err := fs.Read("/usr/bin/ls", ""); err == nil {
		t.Log("binary read returned no error (check message)")
	}
}

func TestLiveReconnect(t *testing.T) {
	e := newEnv(t)
	s := e.open(session.Opts{Cwd: e.tmp})
	e.do(s, core.RunRequest{Cmds: cmds("true")}, nil)
	// Kill our own sshd connection processes from the server side.
	e.do(s, core.RunRequest{Cmds: cmds("pkill -f 'sshd-session: root@notty' ; pkill -f 'sshd: root@notty'; true")}, nil)
	time.Sleep(time.Second)
	res := e.do(s, core.RunRequest{Cmds: cmds("echo back; pwd")}, nil)
	contains(t, res.Cmds[0].Stdout, "back")
	contains(t, res.Cmds[0].Stdout, e.tmp)
	t.Logf("reconnected=%v stats=%+v", res.Reconnected, e.pool.Stats())
}
