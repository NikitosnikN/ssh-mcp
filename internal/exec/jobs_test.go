package exec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
)

func startJob(t *testing.T, e *env, cmd string) string {
	t.Helper()
	res := e.do(core.RunRequest{Background: true, Cmds: cmds(cmd)})
	wantStatus(t, res, "job")
	id := strings.Fields(res.Cmds[0].Note)[1]
	if !strings.HasPrefix(id, "j") {
		t.Fatalf("job id %q in %q", id, res.Cmds[0].Note)
	}
	contains(t, res.Text, "job "+id+" started")
	return id
}

func eventually(t *testing.T, d time.Duration, msg string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", msg)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestJobLifecycleStandard(t *testing.T) {
	e := newEnv(t)
	jobs := e.run.Jobs()
	id := startJob(t, e, "echo one; sleep 0.6; echo two; echo err >&2; sleep 0.3; echo three")
	rt := filepath.Join("/tmp", "ssh-mcp-"+e.sess.ID)
	t.Cleanup(func() { _ = os.RemoveAll(rt) })

	// First read: only the early output, job still running.
	eventually(t, 5*time.Second, "first line", func() bool {
		r, err := jobs.Read(ctxT(t), id)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(r.Stdout, "one") && r.Status == JobRunning
	})
	list := jobs.List(ctxT(t), e.sess.ID)
	if len(list) != 1 || list[0].ID != id || list[0].Status != JobRunning {
		t.Errorf("list: %+v", list)
	}

	res, err := jobs.Wait(ctxT(t), id, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != JobDone || res.Exit != 0 {
		t.Fatalf("wait: %+v", res)
	}
	// Incremental: "one" was delivered by the earlier read(s).
	notContains(t, res.Stdout, "one")
	contains(t, res.Stdout, "three")
	contains(t, res.Text, id+" done exit=0")

	again, _ := jobs.Read(ctxT(t), id)
	if again.NewOut != 0 || !strings.Contains(again.Text, "no new output") {
		t.Errorf("nothing new expected: %+v", again)
	}
	if !exists(rt+"/jobs/"+id+".rc") && !exists(rt+"/jobs/"+id+".out") {
		t.Errorf("remote files missing in %s", rt)
	}
	if fi, err := os.Stat(rt); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("remote dir perms: %v %v", fi, err)
	}
}

func TestJobIncrementalAndStderr(t *testing.T) {
	e := newEnv(t)
	jobs := e.run.Jobs()
	id := startJob(t, e, "echo a; echo oops >&2; sleep 0.5; echo b")
	t.Cleanup(func() { _ = os.RemoveAll("/tmp/ssh-mcp-" + e.sess.ID) })
	var out, errs string
	eventually(t, 10*time.Second, "job to finish", func() bool {
		r, err := jobs.Read(ctxT(t), id)
		if err != nil {
			t.Fatal(err)
		}
		out += r.Stdout + "\n"
		errs += r.Stderr
		return r.Finished()
	})
	if strings.Count(out, "a") != 1 || strings.Count(out, "b") != 1 {
		t.Errorf("each line exactly once, got %q", out)
	}
	contains(t, errs, "oops")
}

func TestJobExitCodeAndCwdEnv(t *testing.T) {
	e := newEnv(t)
	jobs := e.run.Jobs()
	_, _ = e.mgr.Set(e.sess.ID, session.Opts{Cwd: "/tmp", Env: map[string]string{"JV": "x y"}})
	id := startJob(t, e, `pwd; echo "$JV"; exit 7`)
	t.Cleanup(func() { _ = os.RemoveAll("/tmp/ssh-mcp-" + e.sess.ID) })
	res, err := jobs.Wait(ctxT(t), id, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != JobDone || res.Exit != 7 {
		t.Fatalf("%+v", res)
	}
	contains(t, res.Stdout, "x y")
	notContains(t, res.Stdout, "SSHMCP")
}

func TestJobWaitTimeout(t *testing.T) {
	e := newEnv(t)
	jobs := e.run.Jobs()
	id := startJob(t, e, "sleep 30")
	t.Cleanup(func() { _ = os.RemoveAll("/tmp/ssh-mcp-" + e.sess.ID) })
	start := time.Now()
	res, err := jobs.Wait(ctxT(t), id, 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != JobRunning || time.Since(start) > 5*time.Second {
		t.Errorf("wait must time out while running: %+v after %v", res, time.Since(start))
	}
	if err := jobs.Kill(ctxT(t), id); err != nil {
		t.Fatal(err)
	}
}

func TestJobKill(t *testing.T) {
	e := newEnv(t)
	jobs := e.run.Jobs()
	id := startJob(t, e, "sleep 60 & sleep 60; wait")
	t.Cleanup(func() { _ = os.RemoveAll("/tmp/ssh-mcp-" + e.sess.ID) })
	if err := jobs.Kill(ctxT(t), id); err != nil {
		t.Fatal(err)
	}
	res, err := jobs.Read(ctxT(t), id)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != JobKilled && res.Status != JobDone {
		t.Errorf("status after kill: %s", res.Status)
	}
	if res.Status == JobDone && res.Exit == 0 {
		t.Errorf("killed job must not look successful: %+v", res)
	}
	if e.srv.RunningExecs() != 0 {
		t.Errorf("exec channels left open: %d", e.srv.RunningExecs())
	}
	if err := jobs.Kill(ctxT(t), id); err != nil {
		t.Errorf("kill of a finished job must be a no-op: %v", err)
	}
	if _, err := jobs.Get("j999"); err == nil {
		t.Error("unknown job")
	}
}

func TestJobReadonlyChannelBound(t *testing.T) {
	e := newEnv(t)
	jobs := e.run.Jobs()
	if _, err := e.mgr.Set(e.sess.ID, session.Opts{Mode: core.ModeReadonly}); err != nil {
		t.Fatal(err)
	}
	id := startJob(t, e, "echo first; sleep 0.4; echo second")
	j, _ := jobs.Get(id)
	if !j.Channel {
		t.Fatal("readonly jobs must be channel-bound")
	}
	var out string
	eventually(t, 10*time.Second, "channel job to finish", func() bool {
		r, err := jobs.Read(ctxT(t), id)
		if err != nil {
			t.Fatal(err)
		}
		out += r.Stdout + "\n"
		return r.Finished()
	})
	if strings.Count(out, "first") != 1 || strings.Count(out, "second") != 1 {
		t.Errorf("incremental output wrong: %q", out)
	}
	// Nothing was written on the host.
	if exists("/tmp/ssh-mcp-" + e.sess.ID) {
		t.Error("readonly job created a remote directory")
	}
}

func TestJobReadonlyLostOnDisconnectAndKill(t *testing.T) {
	e := newEnv(t)
	jobs := e.run.Jobs()
	_, _ = e.mgr.Set(e.sess.ID, session.Opts{Mode: core.ModeReadonly})
	lost := startJob(t, e, "sleep 30")
	time.Sleep(200 * time.Millisecond)
	e.srv.DropConnections()
	eventually(t, 10*time.Second, "lost state", func() bool {
		r, _ := jobs.Read(ctxT(t), lost)
		return r != nil && r.Status == JobLost
	})

	killed := startJob(t, e, "sleep 30")
	if err := jobs.Kill(ctxT(t), killed); err != nil {
		t.Fatal(err)
	}
	r, _ := jobs.Read(ctxT(t), killed)
	if r.Status != JobKilled {
		t.Errorf("status %s", r.Status)
	}
}

func TestSessionCloseCleansEverything(t *testing.T) {
	e := newEnv(t)
	jobs := e.run.Jobs()
	id := startJob(t, e, "sleep 60")
	rt := "/tmp/ssh-mcp-" + e.sess.ID
	t.Cleanup(func() { _ = os.RemoveAll(rt) })
	if !exists(rt) {
		t.Fatalf("remote dir %s not created", rt)
	}
	pidb, err := os.ReadFile(rt + "/jobs/" + id + ".pid")
	if err != nil {
		t.Fatal(err)
	}
	local := e.sess.Store().Dir()
	if !exists(local) {
		t.Fatal("local dir missing")
	}
	if err := e.mgr.Close(e.sess.ID); err != nil {
		t.Fatal(err)
	}
	if exists(local) {
		t.Error("local store dir must be removed")
	}
	eventually(t, 5*time.Second, "remote dir removal", func() bool { return !exists(rt) })
	if _, err := jobs.Get(id); err == nil {
		t.Error("jobs of a closed session must be forgotten")
	}
	pid := strings.TrimSpace(string(pidb))
	eventually(t, 5*time.Second, "job process to die", func() bool {
		return exec1("kill -0 "+pid+" 2>/dev/null") != nil
	})
}

func TestNoRemoteDirWithoutJobs(t *testing.T) {
	e := newEnv(t)
	e.do(core.RunRequest{Cmds: cmds("true")})
	if exists("/tmp/ssh-mcp-" + e.sess.ID) {
		t.Error("remote dir must be created lazily, only for jobs")
	}
	if err := e.mgr.Close(e.sess.ID); err != nil {
		t.Fatal(err)
	}
	if e.srv.ExecCount() != 1 {
		t.Errorf("close without jobs must not touch the host: %d execs", e.srv.ExecCount())
	}
}
