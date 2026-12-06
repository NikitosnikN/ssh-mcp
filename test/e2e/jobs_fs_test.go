//go:build e2e

package e2e

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBackgroundJob(t *testing.T) {
	sid := openSession(t)
	r := cli(t, 0, "-s", sid, "run", "for i in 1 2 3; do echo tick-$i; sleep 1; done; echo finished", "--bg")
	m := jobIDRe.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("no job id in %q", r.stdout)
	}
	id := m[1]

	jobs := cli(t, 0, "-s", sid, "jobs")
	mustContain(t, jobs.stdout, id, "tick-")

	// wait returns the output produced so far once the job is done.
	w := cli(t, 0, "-s", sid, "job", id, "wait", "--timeout", "30s")
	mustContain(t, w.stdout, id, "done", "finished")

	// read only returns output not seen yet.
	rd := cli(t, 0, "-s", sid, "job", id, "read")
	mustContain(t, rd.stdout, "no new output")

	jobs = cli(t, 0, "-s", sid, "jobs")
	mustContain(t, jobs.stdout, id, "done exit=0")
}

func TestBackgroundJobKill(t *testing.T) {
	sid := openSession(t)
	r := cli(t, 0, "-s", sid, "run", "echo started; sleep 600", "--bg")
	m := jobIDRe.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("no job id in %q", r.stdout)
	}
	id := m[1]
	time.Sleep(time.Second)
	rd := cli(t, 0, "-s", sid, "job", id, "read")
	mustContain(t, rd.stdout, "started")

	cli(t, 0, "-s", sid, "job", id, "kill")
	deadline := time.Now().Add(15 * time.Second)
	for {
		jobs := cli(t, 0, "-s", sid, "jobs")
		if !strings.Contains(jobs.stdout, id+" "+sid+" "+hostAlias+" running") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job still running after kill:\n%s", jobs.stdout)
		}
		time.Sleep(300 * time.Millisecond)
	}
	out := remote(t, "pgrep -f '[s]leep 600' || echo gone")
	if !strings.Contains(out, "gone") {
		t.Errorf("job process survived kill: %q", out)
	}
}

func TestFS(t *testing.T) {
	dir := "/root/e2e-fs"
	remote(t, "rm -rf "+dir+" && mkdir -p "+dir)
	file := dir + "/notes.txt"

	var content strings.Builder
	for i := 1; i <= 10; i++ {
		content.WriteString("line " + strconv.Itoa(i) + "\n")
	}
	body := content.String()
	r := runCLI(&body, "fs", hostAlias, "write", file, "--mode", "0640")
	if r.code != 0 {
		t.Fatalf("fs write: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}

	// Full read and a line range.
	mustContain(t, cli(t, 0, "fs", hostAlias, "read", file).stdout, "line 1", "line 10")
	rng := cli(t, 0, "fs", hostAlias, "read", file, "--lines", "3-5").stdout
	mustContain(t, rng, "line 3", "line 4", "line 5")
	mustNotContain(t, rng, "line 6", "line 2\n")

	// Patch replaces exactly one occurrence.
	cli(t, 0, "fs", hostAlias, "patch", file, "--old", "line 7", "--new", "patched seven")
	if got := remote(t, "sed -n 7p "+file); got != "patched seven" {
		t.Errorf("patch result = %q", got)
	}
	// Patching text that is not there is an error.
	cli(t, 1, "fs", hostAlias, "patch", file, "--old", "no such text", "--new", "x")

	ls := cli(t, 0, "fs", hostAlias, "ls", dir).stdout
	mustContain(t, ls, "notes.txt")

	st := cli(t, 0, "fs", hostAlias, "stat", file).stdout
	mustContain(t, st, "notes.txt", "640")
	if got := remote(t, "stat -c %a "+file); got != "640" {
		t.Errorf("mode = %q, want 640", got)
	}

	// Reading a missing file fails with exit 1.
	cli(t, 1, "fs", hostAlias, "read", dir+"/missing")

	// A session cwd is honoured for relative paths.
	sid := openSession(t, "--cwd", dir)
	mustContain(t, cli(t, 0, "-s", sid, "fs", "read", "notes.txt", "--lines", "1-2").stdout, "line 1", "line 2")
}

func TestOverview(t *testing.T) {
	r := cli(t, 0, "overview", hostAlias)
	mustContain(t, r.stdout, hostAlias)
	if strings.TrimSpace(r.stdout) == "" {
		t.Fatal("empty overview")
	}
	j := cliJSON(t, 0, "overview", hostAlias)
	mustContain(t, strings.ToLower(j.Text), "ubuntu")
}
