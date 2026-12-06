package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func (e *env) wait(req core.WaitRequest) *core.Response {
	e.t.Helper()
	resp, err := e.eng.Wait(ctxT(e.t), core.Caller{}, req)
	if err != nil {
		e.t.Fatalf("Wait: %v", err)
	}
	return resp
}

func waitData(t *testing.T, resp *core.Response) *core.WaitResult {
	t.Helper()
	d, ok := resp.Data.(*core.WaitResult)
	if !ok {
		t.Fatalf("Data is %T, want *core.WaitResult", resp.Data)
	}
	return d
}

func TestWaitFileAppearsAfterDelay(t *testing.T) {
	e := newEnv(t, nil)
	e.run(core.RunRequest{Background: true, Cmds: cmds("sleep 1; touch ready.flag")})
	start := time.Now()
	resp := e.wait(core.WaitRequest{For: []core.WaitCond{{File: "ready.flag"}}, Timeout: "20s", Interval: "200ms"})
	if resp.Failed || resp.IsError {
		t.Fatalf("flags: %+v\n%s", resp, resp.Text)
	}
	contains(t, resp.Text, "wait ok", "(all)", "✓ file ready.flag")
	if d := time.Since(start); d < 800*time.Millisecond || d > 10*time.Second {
		t.Errorf("waited %s", d)
	}
	if got := waitData(t, resp); got.Status != core.WaitOK || got.Met != 1 || got.Total != 1 {
		t.Errorf("data: %+v", got)
	}
	// One SSH channel carried the whole wait: the job start plus one script.
	n := 0
	for _, c := range e.srv.Commands() {
		if strings.Contains(c, "sh -s") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d wait scripts started, want 1", n)
	}
}

func TestWaitFileAbsent(t *testing.T) {
	e := newEnv(t, nil)
	if err := os.WriteFile(filepath.Join(e.srv.Root(), "lock"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	e.run(core.RunRequest{Background: true, Cmds: cmds("sleep 1; rm lock")})
	resp := e.wait(core.WaitRequest{For: []core.WaitCond{{File: "lock", Absent: true}}, Timeout: "20s", Interval: "200ms"})
	contains(t, resp.Text, "wait ok", "✓ file lock absent")
}

func TestWaitLogOnlyLinesAfterStart(t *testing.T) {
	e := newEnv(t, nil)
	logf := filepath.Join(e.srv.Root(), "app.log")
	if err := os.WriteFile(logf, []byte("server ready (old)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A line from before the wait started must not match.
	resp := e.wait(core.WaitRequest{
		For: []core.WaitCond{{Log: "app.log", Pattern: "ready"}}, Timeout: "2s", Interval: "200ms",
	})
	if !resp.Failed {
		t.Fatalf("old line matched:\n%s", resp.Text)
	}
	contains(t, resp.Text, "wait timeout 2s (all): 0/1 met", "✗ log app.log: no match")

	// A line appended while waiting does, and is reported.
	e.run(core.RunRequest{Background: true, Cmds: cmds("sleep 1; echo 'noise'; echo 'server ready (new)' >> app.log")})
	resp = e.wait(core.WaitRequest{
		For: []core.WaitCond{{Log: "app.log", Pattern: "ready"}}, Timeout: "20s", Interval: "200ms",
	})
	if resp.Failed {
		t.Fatalf("new line not seen:\n%s", resp.Text)
	}
	contains(t, resp.Text, "✓ log app.log: server ready (new)")
	if strings.Contains(resp.Text, "(old)") {
		t.Errorf("matched the old line:\n%s", resp.Text)
	}
}

func TestWaitLogRotationAndMissingFile(t *testing.T) {
	e := newEnv(t, nil)
	// The file does not exist at start and is created later.
	e.run(core.RunRequest{Background: true, Cmds: cmds("sleep 1; echo 'boot done' > fresh.log")})
	resp := e.wait(core.WaitRequest{
		For: []core.WaitCond{{Log: "fresh.log", Pattern: "^boot"}}, Timeout: "20s", Interval: "200ms",
	})
	contains(t, resp.Text, "wait ok", "boot done")
}

func TestWaitCmdCondition(t *testing.T) {
	e := newEnv(t, nil)
	e.run(core.RunRequest{Background: true, Cmds: cmds("sleep 1; echo 42 > answer")})
	resp := e.wait(core.WaitRequest{
		For:     []core.WaitCond{{Cmd: "cat answer", Contains: "42"}},
		Timeout: "20s", Interval: "200ms",
	})
	contains(t, resp.Text, "wait ok", "✓ cmd cat answer")

	resp = e.wait(core.WaitRequest{
		For:     []core.WaitCond{{Cmd: "echo nope", Contains: "yes"}},
		Timeout: "1s", Interval: "200ms",
	})
	contains(t, resp.Text, "wait timeout", "✗ cmd echo nope: exit 0, no match")
}

func TestWaitCmdRunsInSessionCwdAndEnv(t *testing.T) {
	e := newEnv(t, nil)
	e.run(core.RunRequest{Cmds: cmds("mkdir -p sub && cd sub && touch here")})
	e.run(core.RunRequest{Env: map[string]string{"WANT": "yes"}, Cmds: cmds("true")})
	resp := e.wait(core.WaitRequest{
		For: []core.WaitCond{{File: "here"}, {Cmd: `[ "$WANT" = yes ]`}}, Timeout: "5s",
	})
	contains(t, resp.Text, "wait ok", "✓ file here")
}

func TestWaitJobCondition(t *testing.T) {
	e := newEnv(t, nil)
	e.eng.runner.Jobs().Poll = 20 * time.Millisecond
	e.run(core.RunRequest{Background: true, Cmds: cmds("sleep 1; exit 3")})
	resp := e.wait(core.WaitRequest{For: []core.WaitCond{{Job: "j1"}}, Timeout: "20s", Interval: "200ms"})
	if resp.Failed {
		t.Fatalf("job not done:\n%s", resp.Text)
	}
	contains(t, resp.Text, "wait ok", "✓ job j1 exit=3")
	// No remote wait script is needed for job-only waits.
	for _, c := range e.srv.Commands() {
		if strings.Contains(c, "sh -s") {
			t.Errorf("unexpected remote script for a job-only wait: %q", c)
		}
	}
}

func TestWaitJobKilledFailsFast(t *testing.T) {
	e := newEnv(t, nil)
	e.run(core.RunRequest{Background: true, Cmds: cmds("sleep 60")})
	if _, err := e.eng.Job(ctxT(t), core.Caller{}, core.JobRequest{Action: "kill", ID: "j1"}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp := e.wait(core.WaitRequest{For: []core.WaitCond{{Job: "j1"}}, Timeout: "30s", Interval: "200ms"})
	if !resp.Failed || waitData(t, resp).Status != core.WaitFailed {
		t.Fatalf("resp: %+v\n%s", resp, resp.Text)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("killed job waited %s", time.Since(start))
	}
	contains(t, resp.Text, "✗ job j1: killed")
}

func TestWaitJobUnknownAndForeign(t *testing.T) {
	e := newEnv(t, nil)
	_, err := e.eng.Wait(ctxT(t), core.Caller{}, core.WaitRequest{For: []core.WaitCond{{Job: "j99"}}})
	wantErrCode(t, err, core.ErrNotFound)
	e.run(core.RunRequest{Background: true, Cmds: cmds("sleep 1")})
	_, err = e.eng.Wait(ctxT(t), core.Caller{Namespace: "other"}, core.WaitRequest{For: []core.WaitCond{{Job: "j1"}}})
	wantErrCode(t, err, core.ErrNotFound)
}

func TestWaitAnyVsAll(t *testing.T) {
	e := newEnv(t, nil)
	if err := os.WriteFile(filepath.Join(e.srv.Root(), "yes"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	conds := []core.WaitCond{{File: "yes"}, {File: "never"}}

	start := time.Now()
	resp := e.wait(core.WaitRequest{For: conds, Any: true, Timeout: "20s", Interval: "200ms"})
	if resp.Failed || time.Since(start) > 5*time.Second {
		t.Fatalf("any must return at once (%s):\n%s", time.Since(start), resp.Text)
	}
	contains(t, resp.Text, "wait ok", "(any)", "✓ file yes", "✗ file never: missing")

	resp = e.wait(core.WaitRequest{For: conds, Timeout: "1s", Interval: "200ms"})
	if !resp.Failed {
		t.Fatalf("all must fail:\n%s", resp.Text)
	}
	contains(t, resp.Text, "wait timeout 1s (all): 1/2 met", "✓ file yes", "✗ file never: missing")
	d := waitData(t, resp)
	if d.Status != core.WaitTimeout || d.Met != 1 || d.Total != 2 || d.Conditions[1].Value != "missing" {
		t.Errorf("data: %+v", d)
	}
}

func TestWaitAnyMixedJobAndRemote(t *testing.T) {
	e := newEnv(t, nil)
	e.eng.runner.Jobs().Poll = 20 * time.Millisecond
	e.run(core.RunRequest{Background: true, Cmds: cmds("sleep 1")})
	start := time.Now()
	resp := e.wait(core.WaitRequest{
		For: []core.WaitCond{{File: "never"}, {Job: "j1"}}, Any: true, Timeout: "30s", Interval: "200ms",
	})
	if resp.Failed {
		t.Fatalf("any with a finishing job failed:\n%s", resp.Text)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("remote script was not stopped after the job finished: %s", time.Since(start))
	}
	contains(t, resp.Text, "(any)", "✓ job j1")
}

func TestWaitTimeoutReportsLastObserved(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.wait(core.WaitRequest{
		For:     []core.WaitCond{{Cmd: "echo hi; exit 4"}, {Process: "no-such-process-xyz-123"}, {File: "zzz"}},
		Timeout: "1s", Interval: "200ms",
	})
	if !resp.Failed || resp.IsError {
		t.Fatalf("flags: %+v", resp)
	}
	contains(t, resp.Text,
		"wait timeout 1s (all): 0/3 met",
		"✗ cmd echo hi; exit 4: exit 4",
		"✗ process no-such-process-xyz-123: not running",
		"✗ file zzz: missing")
	if lines := strings.Count(resp.Text, "\n"); lines != 3 {
		t.Errorf("want 1 summary + 3 lines, got:\n%s", resp.Text)
	}
}

func TestWaitContextCancel(t *testing.T) {
	e := newEnv(t, nil)
	ctx, cancel := context.WithCancel(ctxT(t))
	go func() { time.Sleep(700 * time.Millisecond); cancel() }()
	start := time.Now()
	resp, err := e.eng.Wait(ctx, core.Caller{}, core.WaitRequest{
		For: []core.WaitCond{{File: "never"}}, Timeout: "60s", Interval: "200ms",
	})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 8*time.Second {
		t.Errorf("cancel took %s", time.Since(start))
	}
	if !resp.Failed || waitData(t, resp).Status != core.WaitCancelled {
		t.Errorf("resp: %+v\n%s", resp, resp.Text)
	}
	// The remote script must be gone shortly after (killed through the pool).
	deadline := time.Now().Add(5 * time.Second)
	for e.srv.RunningExecs() != 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if n := e.srv.RunningExecs(); n != 0 {
		t.Errorf("%d remote commands still running after cancel", n)
	}
}

func TestWaitReadonlyDeniesCmdBeforeAnythingRuns(t *testing.T) {
	e := newEnv(t, nil)
	// Standard mode: the same command is not denied (it just does not hold).
	resp, err := e.eng.Wait(ctxT(t), core.Caller{}, core.WaitRequest{
		For: []core.WaitCond{{Cmd: "write /etc/x"}}, Timeout: "1s", Interval: "200ms",
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.IsError {
		t.Fatalf("standard mode must not deny: %+v", resp)
	}

	ro, err := e.eng.Session(ctxT(t), core.Caller{}, core.SessionRequest{Action: "open", Mode: core.ModeReadonly})
	if err != nil {
		t.Fatal(err)
	}
	sid := strings.Fields(ro.Text)[1]
	before := e.srv.ExecCount()
	resp, err = e.eng.Wait(ctxT(t), core.Caller{}, core.WaitRequest{
		Session: sid, For: []core.WaitCond{{File: "x"}, {Cmd: "write /etc/x"}}, Timeout: "5s",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.IsError || !resp.Failed {
		t.Errorf("flags: %+v", resp)
	}
	contains(t, resp.Text, "wait denied", "✗ cmd write /etc/x: denied: writes files")
	for _, c := range e.srv.Commands()[before:] {
		if strings.Contains(c, "sh -s") {
			t.Errorf("wait script ran despite denial: %q", c)
		}
	}
}

func TestWaitReadonlyAllowsBuiltinsAndSafeCmd(t *testing.T) {
	e := newEnv(t, nil)
	ro, err := e.eng.Session(ctxT(t), core.Caller{}, core.SessionRequest{Action: "open", Mode: core.ModeReadonly})
	if err != nil {
		t.Fatal(err)
	}
	sid := strings.Fields(ro.Text)[1]
	if err := os.WriteFile(filepath.Join(e.srv.Root(), "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	resp, err := e.eng.Wait(ctxT(t), core.Caller{}, core.WaitRequest{
		Session: sid, For: []core.WaitCond{{File: "f"}}, Timeout: "5s",
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Failed {
		t.Fatalf("readonly wait with built-in kinds failed:\n%s", resp.Text)
	}
	contains(t, resp.Text, "wait ok", "[guard: readonly")

	resp, err = e.eng.Wait(ctxT(t), core.Caller{}, core.WaitRequest{
		Session: sid, For: []core.WaitCond{{Cmd: "test -e f"}}, Timeout: "5s",
	})
	if err != nil || resp.Failed {
		t.Fatalf("safe cmd in readonly: %v\n%s", err, resp.Text)
	}
}

func TestWaitConfirmCountsAsDeny(t *testing.T) {
	e := newEnv(t, nil)
	resp, err := e.eng.Wait(ctxT(t), core.Caller{}, core.WaitRequest{
		For: []core.WaitCond{{Cmd: "risky thing"}}, Timeout: "5s",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.IsError || resp.Confirm != nil {
		t.Fatalf("resp: %+v", resp)
	}
	contains(t, resp.Text, "needs confirmation, which wait cannot ask for")
}

func TestWaitCallerMaxModeCapsToReadonly(t *testing.T) {
	e := newEnv(t, nil)
	resp, err := e.eng.Wait(ctxT(t), core.Caller{MaxMode: core.ModeReadonly}, core.WaitRequest{
		For: []core.WaitCond{{Cmd: "write x"}}, Timeout: "5s",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.IsError {
		t.Errorf("cap to readonly not applied:\n%s", resp.Text)
	}
}

func TestWaitInvalidPatternIsBadRequest(t *testing.T) {
	e := newEnv(t, nil)
	_, err := e.eng.Wait(ctxT(t), core.Caller{}, core.WaitRequest{
		For: []core.WaitCond{{Log: "x.log", Pattern: "(unclosed"}}, Timeout: "5s",
	})
	wantErrCode(t, err, core.ErrBadRequest)
}

func TestWaitAudit(t *testing.T) {
	dir := t.TempDir()
	auditFile := filepath.Join(dir, "audit.jsonl")
	e := newEnv(t, func(c *config.Config) { c.Audit.File = auditFile })
	e.wait(core.WaitRequest{For: []core.WaitCond{{File: "nope"}}, Timeout: "1s", Interval: "200ms"})
	_ = e.eng.Close()
	b, err := os.ReadFile(auditFile)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, string(b), `"action":"wait"`, "file nope", `"error":"timeout"`)
}
