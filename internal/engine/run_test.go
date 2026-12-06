package engine

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func TestRunSingleAndBatch(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.run(core.RunRequest{Cmds: cmds("echo hello")}) // single host: no host needed
	contains(t, resp.Text, "test s1", "[1 echo hello] ok", "hello")
	if resp.Failed || resp.IsError {
		t.Errorf("flags: %+v", resp)
	}

	resp = e.run(core.RunRequest{Host: "test", Cmds: cmds("echo a", "echo b", "echo c")})
	contains(t, resp.Text, "[1 echo a] ok", "[2 echo b] ok", "[3 echo c] ok")
}

func TestRunFailedFlag(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.run(core.RunRequest{Cmds: cmds("echo ok", "exit 3")})
	if !resp.Failed || resp.IsError {
		t.Errorf("Failed=%v IsError=%v", resp.Failed, resp.IsError)
	}
	contains(t, resp.Text, "exit=3")
}

func TestRunParallelAndFailFast(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.run(core.RunRequest{Cmds: cmds("echo p1", "echo p2", "echo p3"), Parallel: true})
	contains(t, resp.Text, "p1", "p2", "p3")

	resp = e.run(core.RunRequest{Cmds: cmds("echo first", "exit 1", "echo never"), OnError: core.OnErrorFailFast})
	if !strings.Contains(resp.Text, "skipped") || strings.Contains(resp.Text, "never\n") {
		t.Errorf("fail_fast:\n%s", resp.Text)
	}
	if !resp.Failed {
		t.Error("fail_fast run must be Failed")
	}
}

func TestRunCwdPersistsAcrossRuns(t *testing.T) {
	e := newEnv(t, nil)
	e.run(core.RunRequest{Cmds: cmds("mkdir -p sub/dir && cd sub/dir")})
	resp := e.run(core.RunRequest{Cmds: cmds("pwd")})
	contains(t, resp.Text, "sub/dir")
}

func TestRunRequiresHostWhenAmbiguous(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Hosts["other"] = c.Hosts["test"] })
	_, err := e.eng.Run(ctxT(t), core.Caller{}, core.RunRequest{Cmds: cmds("id")})
	wantErrCode(t, err, core.ErrBadRequest)
	_, err = e.eng.Run(ctxT(t), core.Caller{}, core.RunRequest{Host: "nope", Cmds: cmds("id")})
	wantErrCode(t, err, core.ErrNotFound)
	_, err = e.eng.Run(ctxT(t), core.Caller{}, core.RunRequest{Host: "test"})
	wantErrCode(t, err, core.ErrBadRequest)
}

func TestCallerHostsRestriction(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Hosts["other"] = c.Hosts["test"] })
	c := core.Caller{Hosts: []string{"test"}}
	// Only one allowed host: it is the implicit target.
	resp, err := e.eng.Run(ctxT(t), c, core.RunRequest{Cmds: cmds("echo hi")})
	if err != nil || !strings.Contains(resp.Text, "hi") {
		t.Fatalf("resp %v err %v", resp, err)
	}
	_, err = e.eng.Run(ctxT(t), c, core.RunRequest{Host: "other", Cmds: cmds("echo hi")})
	wantErrCode(t, err, core.ErrForbidden)
}

func TestReadonlyDenyViaGuard(t *testing.T) {
	e := newEnv(t, nil)
	before := e.srv.ExecCount()
	resp := e.run(core.RunRequest{Readonly: true, Cmds: cmds("echo fine", "write /etc/x", "echo also")})
	if !resp.IsError || !resp.Failed {
		t.Errorf("flags: %+v", resp)
	}
	contains(t, resp.Text, "denied", "writes files", "use read", "[guard: readonly")
	// Only the sandbox probe may have reached the host: nothing else ran.
	for _, c := range e.srv.Commands()[before:] {
		if strings.Contains(c, "echo") {
			t.Errorf("command executed despite deny: %q", c)
		}
	}
	if strings.Contains(resp.Text, "fine\n") {
		t.Errorf("output of allowed command leaked:\n%s", resp.Text)
	}
}

func TestReadonlyAllowedRunsWithGuardTag(t *testing.T) {
	// bwrap is almost surely missing locally; with sandbox none the tag is "ast".
	e := newEnv(t, func(c *config.Config) {
		h := c.Hosts["test"]
		h.Readonly.Sandbox = "none"
		c.Hosts["test"] = h
	})
	resp := e.run(core.RunRequest{Readonly: true, Cmds: cmds("echo ro")})
	contains(t, resp.Text, "[guard: readonly ast]", "ro")
	if e.guard.sandboxSeen {
		t.Error("sandbox flag must be false with sandbox: none")
	}
}

func TestReadonlySandboxProbeAndWrap(t *testing.T) {
	e := newEnv(t, nil)
	// Probing is done once per host and cached.
	resp := e.run(core.RunRequest{Readonly: true, Cmds: cmds("echo one")})
	e.run(core.RunRequest{Readonly: true, Cmds: cmds("echo two")})
	probes := 0
	for _, c := range e.srv.Commands() {
		if c == probeCmd {
			probes++
		}
	}
	if probes != 1 {
		t.Errorf("probe ran %d times", probes)
	}
	// Whatever the local bwrap situation is, the tag must match the flag.
	want := "[guard: " + guardTag(e.guard.sandboxSeen) + "]"
	contains(t, resp.Text, want)
}

func TestRunWithFakeBwrap(t *testing.T) {
	// A fake bwrap on PATH of the emulated host: probe succeeds and the
	// wrapper executes the inner script.
	dir := t.TempDir()
	fake := "#!/bin/bash\nwhile [ \"$1\" != \"--\" ] && [ $# -gt 0 ]; do shift; done\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "bwrap"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	e := newEnv(t, nil)
	resp := e.run(core.RunRequest{Readonly: true, Cmds: cmds("echo sandboxed")})
	contains(t, resp.Text, "[guard: readonly ast+bwrap]", "sandboxed")
	if !e.guard.sandboxSeen {
		t.Error("guard must be told about the sandbox")
	}
	var wrapped bool
	for _, c := range e.srv.Commands() {
		if strings.HasPrefix(c, "bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run/user --die-with-parent -- bash -c ") {
			wrapped = true
		}
	}
	if !wrapped {
		t.Errorf("no bwrap-wrapped command: %q", e.srv.Commands())
	}
}

func TestSandboxBwrapRequiredButMissing(t *testing.T) {
	t.Setenv("PATH", "/usr/bin:/bin") // no bwrap on the emulated host
	e := newEnv(t, func(c *config.Config) {
		h := c.Hosts["test"]
		h.Readonly.Sandbox = "bwrap"
		c.Hosts["test"] = h
	})
	if _, err := os.Stat("/usr/bin/bwrap"); err == nil {
		t.Skip("real bwrap installed")
	}
	_, err := e.eng.Run(ctxT(t), core.Caller{}, core.RunRequest{Readonly: true, Cmds: cmds("echo x")})
	wantErrCode(t, err, core.ErrForbidden)
}

func TestConfirmTokenFlow(t *testing.T) {
	e := newEnv(t, nil)
	req := core.RunRequest{Cmds: cmds("echo before", "echo risky thing")}
	first := e.run(req)
	if first.Confirm == nil || first.Confirm.Token == "" || !first.IsError {
		t.Fatalf("want confirm request, got %+v", first)
	}
	if first.Confirm.Reason != "risky command" || !strings.Contains(first.Confirm.Command, "risky") {
		t.Errorf("confirm: %+v", first.Confirm)
	}
	if strings.Contains(first.Text, "before\n") {
		t.Errorf("nothing may run before confirmation:\n%s", first.Text)
	}

	// A token for a different batch is refused (and not consumed).
	other := core.RunRequest{Cmds: cmds("echo risky other"), ConfirmToken: first.Confirm.Token}
	_, err := e.eng.Run(ctxT(t), core.Caller{}, other)
	wantErrCode(t, err, core.ErrForbidden)

	req.ConfirmToken = first.Confirm.Token
	second := e.run(req)
	if second.Confirm != nil || second.IsError {
		t.Fatalf("confirmed run: %+v", second)
	}
	contains(t, second.Text, "before", "risky thing")

	// Single use.
	_, err = e.eng.Run(ctxT(t), core.Caller{}, req)
	wantErrCode(t, err, core.ErrForbidden)
}

func TestConfirmTokenExpires(t *testing.T) {
	e := newEnv(t, nil)
	now := e.eng.now()
	e.eng.now = func() time.Time { return now }
	req := core.RunRequest{Cmds: cmds("echo risky")}
	first := e.run(req)
	e.eng.now = func() time.Time { return now.Add(confirmTTL + time.Second) }
	req.ConfirmToken = first.Confirm.Token
	_, err := e.eng.Run(ctxT(t), core.Caller{}, req)
	wantErrCode(t, err, core.ErrForbidden)
}

func TestDenyBeatsConfirm(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.run(core.RunRequest{Cmds: cmds("echo risky", "hardstop now")})
	if resp.Confirm != nil || !resp.IsError {
		t.Fatalf("a denied batch must not ask for confirmation: %+v", resp)
	}
	contains(t, resp.Text, "never")
}

func TestFullModeSkipsConfirm(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		h := c.Hosts["test"]
		h.Mode = core.ModeFull
		c.Hosts["test"] = h
	})
	resp := e.run(core.RunRequest{Cmds: cmds("echo risky")})
	if resp.Confirm != nil || resp.IsError {
		t.Fatalf("full mode: %+v", resp)
	}
}

func TestCallerMaxModeCap(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		h := c.Hosts["test"]
		h.Mode = core.ModeFull
		c.Hosts["test"] = h
	})
	// Session is full; a standard-capped caller gets confirmation for risky.
	resp := e.runAs(core.Caller{MaxMode: core.ModeStandard}, core.RunRequest{Cmds: cmds("echo risky")})
	if resp.Confirm == nil {
		t.Fatalf("MaxMode standard must cap full: %+v", resp)
	}
	// A readonly-capped caller is checked in readonly mode.
	resp = e.runAs(core.Caller{MaxMode: core.ModeReadonly}, core.RunRequest{Cmds: cmds("write x")})
	if !resp.IsError || !strings.Contains(resp.Text, "writes files") {
		t.Fatalf("MaxMode readonly: %+v", resp)
	}
}

func TestBackgroundRunStartsJob(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.run(core.RunRequest{Background: true, Cmds: cmds("echo bg-out")})
	contains(t, resp.Text, "job j1 started")
}

func TestRunAuditsEveryCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	e := newEnv(t, func(c *config.Config) { c.Audit.File = path })
	e.run(core.RunRequest{Cmds: cmds("echo a", "exit 2")})
	e.run(core.RunRequest{Cmds: cmds("echo risky")}) // confirm → audited
	_ = e.eng.Close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 3 {
		t.Fatalf("audit lines: %d\n%s", len(lines), b)
	}
	contains(t, string(b), `"cmd":"echo a"`, `"exit":2`, `"decision":"confirm"`)
}

func TestConcurrentRunsRace(t *testing.T) {
	e := newEnv(t, nil)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.eng.Run(ctxT(t), core.Caller{}, core.RunRequest{Cmds: cmds("echo x")}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}
