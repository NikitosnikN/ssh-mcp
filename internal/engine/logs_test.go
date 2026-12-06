package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
)

func (e *env) logs(req core.LogsRequest) *core.Response {
	e.t.Helper()
	resp, err := e.eng.Logs(ctxT(e.t), core.Caller{}, req)
	if err != nil {
		e.t.Fatalf("Logs: %v", err)
	}
	return resp
}

func (e *env) logFile(name string) string { return filepath.Join(e.srv.Root(), name) }

func writeLog(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func appendLog(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		t.Fatal(err)
	}
}

func sshdLines(n int, start int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("Dec  6 14:%02d:%02d web1 sshd[%d]: Connection reset by 203.0.113.%d port %d",
			(start+i)/60%60, (start+i)%60, 1000+start+i, (start+i)%250+1, 40000+start+i)
	}
	return out
}

func logData(t *testing.T, r *core.Response) *LogsData {
	t.Helper()
	d, ok := r.Data.(*LogsData)
	if !ok {
		t.Fatalf("Data is %T, want *LogsData\n%s", r.Data, r.Text)
	}
	return d
}

func TestLogsFileClusters(t *testing.T) {
	e := newEnv(t, nil)
	path := e.logFile("auth.log")
	lines := sshdLines(300, 0)
	lines = append(lines,
		"Dec  6 15:00:00 web1 sshd[9]: error: maximum authentication attempts exceeded for root from 198.51.100.9 port 22 ssh2",
		"Dec  6 15:00:01 web1 cron[3]: (root) CMD (run-parts /etc/cron.hourly)",
	)
	writeLog(t, path, lines...)

	resp := e.logs(core.LogsRequest{File: path})
	if resp.IsError {
		t.Fatalf("error: %s", resp.Text)
	}
	contains(t, resp.Text, "logs file "+path, "302 lines → 3 templates, 1 err",
		"×300 sshd: Connection reset by <IP> port <NUM>", "[out:o")
	if strings.Contains(resp.Text, "203.0.113.") && strings.Count(resp.Text, "\n") > 6 {
		t.Errorf("raw lines leaked:\n%s", resp.Text)
	}
	d := logData(t, resp)
	if d.Records != 302 || len(d.Clusters) != 3 || d.Output == "" {
		t.Errorf("data: %+v", d)
	}
	if len(resp.Text) > 700 {
		t.Errorf("summary is not compact (%d bytes):\n%s", len(resp.Text), resp.Text)
	}

	// The raw text is stored: the output tool can slice it.
	out, err := e.eng.Output(ctxT(t), core.Caller{}, core.OutputRequest{ID: d.Output, Grep: "maximum authentication"})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out.Text, "maximum authentication attempts")
	if strings.Contains(out.Text, "\x1eSTAT") {
		t.Errorf("stat line leaked into stored output: %q", out.Text)
	}
}

func TestLogsLevelFilterAndGrep(t *testing.T) {
	e := newEnv(t, nil)
	path := e.logFile("app.log")
	writeLog(t, path,
		"2026-12-06 14:00:00 INFO app: started",
		"2026-12-06 14:00:01 WARNING app: disk 91% full",
		"2026-12-06 14:00:02 ERROR app: query 1 failed",
		"2026-12-06 14:00:03 ERROR app: query 2 failed",
		"2026-12-06 14:00:04 DEBUG app: tick",
	)
	resp := e.logs(core.LogsRequest{File: path, Level: "warn"})
	contains(t, resp.Text, "level>=warn", "3 lines → 2 templates", "×2 E app: query <NUM> failed", "W 2026-12-06 14:00:01 WARNING app: disk 91% full", "2 below level filter")
	if strings.Contains(resp.Text, "started") || strings.Contains(resp.Text, "tick") {
		t.Errorf("lower levels leaked:\n%s", resp.Text)
	}

	resp = e.logs(core.LogsRequest{File: path, Grep: "query"})
	contains(t, resp.Text, "grep query", "2 lines → 1 template", "×2")
	if d := logData(t, resp); d.Records != 2 {
		t.Errorf("grep records = %d", d.Records)
	}

	resp = e.logs(core.LogsRequest{File: path, Level: "crit"})
	contains(t, resp.Text, "no lines at level crit")

	resp = e.logs(core.LogsRequest{File: path, Grep: "nothing-like-this"})
	contains(t, resp.Text, "no log lines matching the filter")
}

func TestLogsRawAndLinesCap(t *testing.T) {
	e := newEnv(t, nil)
	path := e.logFile("n.log")
	var lines []string
	for i := 0; i < 50; i++ {
		lines = append(lines, fmt.Sprintf("2026-12-06 14:00:%02d INFO app: line %d", i, i))
	}
	writeLog(t, path, lines...)
	resp := e.logs(core.LogsRequest{File: path, Raw: true, Lines: 5})
	contains(t, resp.Text, "line 49", "line 45")
	if strings.Contains(resp.Text, "line 44") || strings.Contains(resp.Text, "×") {
		t.Errorf("raw tail must be the last 5 lines, unclustered:\n%s", resp.Text)
	}
	no := false
	resp = e.logs(core.LogsRequest{File: path, Group: &no, Lines: 3})
	contains(t, resp.Text, "line 49")
}

func TestLogsSinceLastFile(t *testing.T) {
	e := newEnv(t, nil)
	path := e.logFile("svc.log")
	writeLog(t, path, sshdLines(5, 0)...)
	req := core.LogsRequest{File: path, SinceLast: true}

	first := e.logs(req)
	contains(t, first.Text, "5 lines → 1 template")

	again := e.logs(req)
	contains(t, again.Text, "no new lines")
	if !logData(t, again).NoNew {
		t.Error("NoNew flag not set")
	}

	appendLog(t, path, "Dec  6 16:00:00 web1 sshd[1]: error: fresh failure", "Dec  6 16:00:01 web1 sshd[1]: error: fresh failure")
	third := e.logs(req)
	contains(t, third.Text, "2 lines → 1 template, 2 err", "×2 E sshd: fresh failure")
	if strings.Contains(third.Text, "Connection reset") {
		t.Errorf("old lines repeated:\n%s", third.Text)
	}
	contains(t, e.logs(req).Text, "no new lines")

	// A different grep is a different source: it starts from scratch.
	other := e.logs(core.LogsRequest{File: path, SinceLast: true, Grep: "fresh"})
	contains(t, other.Text, "2 lines")

	// Without since_last the whole tail is returned.
	full := e.logs(core.LogsRequest{File: path})
	contains(t, full.Text, "7 lines")
}

func TestLogsSinceLastKeepsPartialLine(t *testing.T) {
	e := newEnv(t, nil)
	path := e.logFile("p.log")
	writeLog(t, path, "2026-12-06 14:00:00 INFO app: one")
	req := core.LogsRequest{File: path, SinceLast: true}
	e.logs(req)

	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = f.WriteString("2026-12-06 14:00:01 INFO app: tw") // still being written
	_ = f.Close()
	contains(t, e.logs(req).Text, "no new lines")

	appendLog(t, path, "o")
	resp := e.logs(req)
	contains(t, resp.Text, "1 line", "app: two")
}

func TestLogsRotationDetected(t *testing.T) {
	e := newEnv(t, nil)
	path := e.logFile("rot.log")
	writeLog(t, path, sshdLines(20, 0)...)
	req := core.LogsRequest{File: path, SinceLast: true}
	e.logs(req)

	// logrotate: move the file away and start a new, smaller one.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	writeLog(t, path, "Dec  6 17:00:00 web1 app[1]: error: after rotation")
	resp := e.logs(req)
	contains(t, resp.Text, "(rotated)", "after rotation")
	if !logData(t, resp).Rotated || strings.Contains(resp.Text, "Connection reset") {
		t.Errorf("rotation handling:\n%s", resp.Text)
	}
	// The next call is back to normal.
	appendLog(t, path, "Dec  6 17:00:05 web1 app[1]: error: later")
	resp = e.logs(req)
	contains(t, resp.Text, "later")
	if strings.Contains(resp.Text, "rotated") {
		t.Errorf("rotation reported twice:\n%s", resp.Text)
	}

	// copytruncate: same inode, the file shrinks.
	if err := os.WriteFile(path, []byte("Dec  6 18:00:00 web1 app[1]: error: truncated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resp = e.logs(req)
	contains(t, resp.Text, "(rotated)", "truncated")
}

func TestLogsValidation(t *testing.T) {
	e := newEnv(t, nil)
	tests := []struct {
		name string
		req  core.LogsRequest
		want string
	}{
		{"no source", core.LogsRequest{}, "exactly one source"},
		{"two sources", core.LogsRequest{File: "/a", Unit: "nginx"}, "exactly one source"},
		{"all sources", core.LogsRequest{File: "/a", Unit: "n", Docker: "c", Journal: true}, "exactly one source"},
		{"bad level", core.LogsRequest{Journal: true, Level: "loud"}, "invalid level"},
		{"bad grep", core.LogsRequest{File: "/a", Grep: "("}, "invalid grep"},
		{"bad since", core.LogsRequest{Journal: true, Since: "yesterdayish"}, "invalid since"},
		{"lines too big", core.LogsRequest{File: "/a", Lines: 20001}, "exceeds the maximum"},
		{"negative lines", core.LogsRequest{File: "/a", Lines: -1}, "must be positive"},
		{"flag-like unit", core.LogsRequest{Unit: "--output=x"}, "invalid unit"},
		{"boot for docker", core.LogsRequest{Docker: "web", Since: "boot"}, "since=boot"},
		{"since for file", core.LogsRequest{File: "/a", Since: "1h"}, "not supported for files"},
		{"bad sort", core.LogsRequest{File: "/a", Sort: "random"}, "invalid sort"},
	}
	for _, tt := range tests {
		_, err := e.eng.Logs(ctxT(t), core.Caller{}, tt.req)
		wantErrCode(t, err, core.ErrBadRequest)
		if !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error %q lacks %q", tt.name, err, tt.want)
		}
	}
	if n := e.srv.ExecCount(); n != 0 {
		t.Errorf("invalid requests reached the host (%d execs)", n)
	}
}

func TestLogsMissingFileFails(t *testing.T) {
	e := newEnv(t, nil)
	resp := e.logs(core.LogsRequest{File: e.logFile("absent.log")})
	if !resp.IsError || !resp.Failed {
		t.Fatalf("want error response: %+v", resp)
	}
	contains(t, resp.Text, "not a regular file")
}

func TestLogsReadonlyGuardDeny(t *testing.T) {
	e := newEnv(t, nil)
	path := e.logFile("write.log") // the test guard denies "write" in readonly mode
	writeLog(t, path, "2026-12-06 14:00:00 INFO app: hi")

	// standard mode passes
	if r := e.logs(core.LogsRequest{File: path}); r.IsError {
		t.Fatalf("standard denied: %s", r.Text)
	}
	before := e.srv.ExecCount()

	resp, err := e.eng.Logs(ctxT(t), core.Caller{MaxMode: core.ModeReadonly}, core.LogsRequest{File: path})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.IsError || !resp.Failed {
		t.Fatalf("readonly must deny: %+v", resp)
	}
	contains(t, resp.Text, "logs denied", "writes files")
	for _, c := range e.srv.Commands()[before:] {
		if strings.Contains(c, "tail") {
			t.Errorf("denied read still ran: %s", c)
		}
	}
	found := false
	for _, c := range e.guard.calls {
		if strings.HasPrefix(c, "readonly:tail -n") {
			found = true
		}
	}
	if !found {
		t.Errorf("guard not asked in readonly mode: %v", e.guard.calls)
	}

	// An allowed read in readonly mode succeeds and carries the guard tag.
	ok := e.logFile("fine.log")
	writeLog(t, ok, "2026-12-06 14:00:00 INFO app: hi")
	resp, err = e.eng.Logs(ctxT(t), core.Caller{MaxMode: core.ModeReadonly}, core.LogsRequest{File: ok})
	if err != nil || resp.IsError {
		t.Fatalf("readonly allowed read failed: %v %+v", err, resp)
	}
	contains(t, resp.Text, "[guard: readonly")
}

func TestLogsRedactsSecrets(t *testing.T) {
	e := newEnv(t, nil)
	path := e.logFile("sec.log")
	writeLog(t, path, "2026-12-06 14:00:00 ERROR app: login failed password=hunter2 for bob")
	resp := e.logs(core.LogsRequest{File: path})
	if strings.Contains(resp.Text, "hunter2") {
		t.Errorf("secret leaked:\n%s", resp.Text)
	}
	d := logData(t, resp)
	for _, c := range d.Clusters {
		if strings.Contains(c.Example, "hunter2") || strings.Contains(c.Template, "hunter2") {
			t.Errorf("secret in data: %+v", c)
		}
	}
}

func TestLogsCursorsAreSessionScoped(t *testing.T) {
	e := newEnv(t, nil)
	path := e.logFile("a.log")
	writeLog(t, path, "2026-12-06 14:00:00 INFO app: x")

	s2, err := e.eng.Session(ctxT(t), core.Caller{}, core.SessionRequest{Action: "open", Host: "test"})
	if err != nil {
		t.Fatal(err)
	}
	sid := s2.Data.(session.Info).ID

	def := core.LogsRequest{File: path, SinceLast: true}
	contains(t, e.logs(def).Text, "1 line")
	contains(t, e.logs(def).Text, "no new lines")

	// Another session has its own cursor, so it still sees the line.
	other := core.LogsRequest{File: path, SinceLast: true, Session: sid}
	resp, err := e.eng.Logs(ctxT(t), core.Caller{}, other)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, resp.Text, "1 line")

	// Closing a session drops its cursors.
	if _, err := e.eng.Session(ctxT(t), core.Caller{}, core.SessionRequest{Action: "close", Session: sid}); err != nil {
		t.Fatal(err)
	}
	e.eng.logs.mu.Lock()
	for k := range e.eng.logs.curs {
		if strings.HasPrefix(k, sid+"\x00") {
			t.Errorf("cursor of closed session kept: %q", k)
		}
	}
	e.eng.logs.mu.Unlock()
}

func TestLogsAudit(t *testing.T) {
	auditFile := filepath.Join(t.TempDir(), "audit.jsonl")
	e := newEnv(t, func(c *config.Config) { c.Audit.File = auditFile })
	path := e.logFile("a.log")
	writeLog(t, path, "2026-12-06 14:00:00 INFO app: x")
	e.logs(core.LogsRequest{File: path})
	_ = e.eng.Close()
	b, err := os.ReadFile(auditFile)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, string(b), `"action":"logs"`, `"decision":"allow"`, "a.log")
}
