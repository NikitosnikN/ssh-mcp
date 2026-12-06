//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHostsAndHealth(t *testing.T) {
	r := cli(t, 0, "hosts")
	mustContain(t, r.stdout, hostAlias, "root@127.0.0.1")
	r = cli(t, 0, "version")
	mustContain(t, r.stdout, "ssh-mcp")
}

func TestSingleRun(t *testing.T) {
	r := cli(t, 0, "run", hostAlias, "echo hello-e2e")
	mustContain(t, r.stdout, "hello-e2e", "ok")

	// Failing command: exit code 1 and exit=N tag.
	r = cli(t, 1, "run", hostAlias, "sh -c 'echo oops >&2; exit 3'")
	mustContain(t, r.stdout, "exit=3", "stderr:", "oops")

	j := cliJSON(t, 1, "run", hostAlias, "false")
	if !j.Failed {
		t.Errorf("failed flag not set: %+v", j)
	}
}

func TestUsageErrors(t *testing.T) {
	cli(t, 2, "run")            // no host / command
	cli(t, 2, "frobnicate")     // unknown command
	cli(t, 2, "run", hostAlias) // no command
	// Transport error: nothing listens on port 1.
	cli(t, 2, "--url", "http://127.0.0.1:1", "--no-autostart", "hosts")
}

func TestSessionCwdPersistence(t *testing.T) {
	sid := openSession(t)
	r := cli(t, 0, "-s", sid, "run", "cd /etc")
	mustContain(t, r.stdout, "cwd=/etc")
	r = cli(t, 0, "-s", sid, "run", "pwd")
	mustContain(t, r.stdout, "/etc")
	// A second session keeps its own cwd.
	other := openSession(t)
	r = cli(t, 0, "-s", other, "run", "pwd")
	mustNotContain(t, r.stdout, "\n/etc\n")

	// Env persists too.
	cli(t, 0, "session", "set", sid, "--env", "E2E_VAR=persisted")
	r = cli(t, 0, "-s", sid, "run", "echo $E2E_VAR")
	mustContain(t, r.stdout, "persisted")

	r = cli(t, 0, "sessions")
	mustContain(t, r.stdout, sid, other)
}

func TestSequentialBatch(t *testing.T) {
	// continue (default): every command runs.
	r := cli(t, 1, "run", hostAlias, "echo one", "false", "echo three")
	mustContain(t, r.stdout, "one", "three", "exit=1")
	mustNotContain(t, r.stdout, "skipped")

	// fail_fast: commands after the failure are skipped.
	r = cli(t, 1, "run", hostAlias, "echo one", "false", "echo three", "--fail-fast")
	mustContain(t, r.stdout, "one", "exit=1", "skipped")
	mustNotContain(t, r.stdout, "\nthree")

	j := cliJSON(t, 1, "run", hostAlias, "echo one", "false", "echo three", "--fail-fast")
	if !j.Failed {
		t.Errorf("fail_fast batch not flagged failed: %+v", j)
	}
}

func TestParallelBatch(t *testing.T) {
	start := time.Now()
	j := cliJSON(t, 0, "run", hostAlias, "sleep 2; echo a", "sleep 2; echo b", "sleep 2; echo c", "--parallel")
	elapsed := time.Since(start)
	mustContain(t, j.Text, "a", "b", "c")
	if n := strings.Count(j.Text, "] ok"); n != 3 {
		t.Errorf("want 3 ok results, got %d:\n%s", n, j.Text)
	}
	// Sequential execution would take at least 6s.
	if elapsed >= 5500*time.Millisecond {
		t.Errorf("batch took %v, commands did not run in parallel", elapsed)
	}
}

func TestTimeoutReported(t *testing.T) {
	r := cli(t, 1, "run", hostAlias, "sleep 30", "--timeout", "1s")
	mustContain(t, r.stdout, "timeout")
}

// A timed-out command must be gone on the host for both logins. sshd ignores
// SSH signal requests of root ("session signalling requires privilege
// separation"), so the root case only passes thanks to the second-channel
// kill that ssh-mcp issues using the pid marker of the command wrapper.
func TestTimeoutKillsRemoteProcess(t *testing.T) {
	for i, alias := range []string{userAlias, hostAlias} {
		// Distinct patterns keep the cases independent of each other.
		pat := "31" + strconv.Itoa(i+1)
		// The sleep is a child of an inner sh, not the wrapper shell itself.
		r := cli(t, 1, "run", alias, "sh -c 'sleep "+pat+"; echo done'", "--timeout", "2s")
		mustContain(t, r.stdout, "timeout")
		out := runCLI(nil, "run", alias, "pgrep -f '[s]leep "+pat+"' || echo gone", "--raw")
		if !strings.Contains(out.stdout, "gone") {
			t.Errorf("%s: remote process survived the timeout:\n%s", alias, out.stdout)
		}
	}
}

func TestBigOutputAndQuery(t *testing.T) {
	r := cli(t, 0, "run", hostAlias, "seq 1 5000")
	m := outIDRe.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("expected a truncated output with [out:ID]:\n%s", r.stdout)
	}
	if len(r.stdout) > 20000 {
		t.Errorf("output not truncated: %d bytes", len(r.stdout))
	}
	id := m[1]

	g := cli(t, 0, "out", id, "--grep", "^4999$")
	mustContain(t, g.stdout, "4999")

	l := cli(t, 0, "out", id, "--lines", "100-103")
	mustContain(t, l.stdout, "100", "101", "102", "103")

	tail := cli(t, 0, "out", id, "--lines", "-3")
	mustContain(t, tail.stdout, "4998", "4999", "5000")

	cli(t, 1, "out", "o99999")
}

func TestExpectAndQuiet(t *testing.T) {
	// --quiet prints only the summary when everything succeeded.
	r := cli(t, 0, "run", hostAlias, "echo noisy-output", "true", "--quiet")
	mustContain(t, r.stdout, "2/2 ok")
	mustNotContain(t, r.stdout, "noisy-output")

	r = cli(t, 1, "run", hostAlias, "echo fine", "sh -c 'echo broken >&2; exit 2'", "--quiet")
	mustContain(t, r.stdout, "1/2 ok", "exit=2", "broken")
	mustNotContain(t, r.stdout, "fine")
}

func TestDangerousCommandStandardMode(t *testing.T) {
	dir := "/root/scratch-x"
	prepare := "mkdir -p " + dir + "/sub && echo data > " + dir + "/sub/f"
	cmd := "rm -rf " + dir
	exists := "test -d " + dir + " && echo present || echo absent"

	// Without --yes the guard either allows the command (policy not wired:
	// exit 0) or asks for confirmation (exit 1, nothing executed).
	remote(t, prepare)
	r := runCLI(nil, "run", hostAlias, cmd)
	switch r.code {
	case 0:
		if got := remote(t, exists); got != "absent" {
			t.Errorf("allowed rm did not remove the dir: %q", got)
		}
	case 1:
		mustContain(t, r.stderr, "needs confirmation", "--yes")
		if got := remote(t, exists); got != "present" {
			t.Errorf("command ran although confirmation was pending: %q", got)
		}
	default:
		t.Fatalf("unexpected exit %d\nstdout:\n%s\nstderr:\n%s", r.code, r.stdout, r.stderr)
	}

	// With --yes the confirm round trip is automatic and the command runs.
	remote(t, prepare)
	cli(t, 0, "run", hostAlias, cmd, "--yes")
	if got := remote(t, exists); got != "absent" {
		t.Errorf("rm -rf with --yes did not run: %q", got)
	}
}

func TestSessionCloseRemovesLocalDir(t *testing.T) {
	r := cli(t, 0, "session", "open", hostAlias)
	m := sessionRe.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("no session id in %q", r.stdout)
	}
	sid := m[1]
	// Produce output so the session dir has content.
	cli(t, 0, "-s", sid, "run", "seq 1 3000")
	dir := filepath.Join(env.storageDir, "ssh-mcp-"+sid)
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("session dir missing while open: %v", err)
	}
	cli(t, 0, "session", "close", sid)
	waitGone(t, dir)
	cli(t, 1, "-s", sid, "run", "true") // closed session is unknown
}
