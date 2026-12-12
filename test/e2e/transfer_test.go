//go:build e2e

package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func writeLocal(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestCopyRoundTrip uploads a tree to the container and downloads it back.
func TestCopyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "site")
	writeLocal(t, filepath.Join(src, "index.html"), "<h1>e2e</h1>\n")
	writeLocal(t, filepath.Join(src, "css", "a.css"), "a{color:red}\n")
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	remote(t, "rm -rf /srv/cp-e2e && mkdir -p /srv/cp-e2e")

	r := cli(t, 0, "cp", "-r", src, hostAlias+":/srv/cp-e2e/")
	mustContain(t, r.stdout, "uploaded "+src+" → "+hostAlias+":/srv/cp-e2e/site", "2 files", "2 dirs", "skipped 1 entry")
	if got := remote(t, "cat /srv/cp-e2e/site/css/a.css; test -e /srv/cp-e2e/site/link || echo nolink"); got != "a{color:red}\nnolink" {
		t.Fatalf("remote tree: %q", got)
	}

	// A single file into an existing local directory, then a tree to a new name.
	remote(t, "printf 'remote-log\\n' > /srv/cp-e2e/app.log && chmod 600 /srv/cp-e2e/app.log")
	back := filepath.Join(dir, "back")
	if err := os.Mkdir(back, 0o755); err != nil {
		t.Fatal(err)
	}
	cli(t, 0, "cp", hostAlias+":/srv/cp-e2e/app.log", back)
	b, err := os.ReadFile(filepath.Join(back, "app.log"))
	if err != nil || string(b) != "remote-log\n" {
		t.Fatalf("downloaded %q, %v", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(back, "app.log")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	cli(t, 0, "cp", "-r", hostAlias+":/srv/cp-e2e/site", filepath.Join(dir, "copy"))
	if b, _ := os.ReadFile(filepath.Join(dir, "copy", "index.html")); string(b) != "<h1>e2e</h1>\n" {
		t.Fatalf("tree download: %q", b)
	}

	// Relative remote paths follow the session's cwd.
	sid := openSession(t)
	cli(t, 0, "-s", sid, "run", "cd /srv/cp-e2e")
	cli(t, 0, "-s", sid, "cp", filepath.Join(src, "index.html"), ":renamed.html")
	if got := remote(t, "cat /srv/cp-e2e/renamed.html"); got != "<h1>e2e</h1>" {
		t.Fatalf("relative upload: %q", got)
	}
}

func TestCopyPolicy(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f.txt")
	writeLocal(t, f, "x")
	ro := openSession(t, "--ro")
	r := cli(t, 1, "-s", ro, "cp", f, ":/tmp/ro-upload.txt")
	mustContain(t, r.stdout+r.stderr, "readonly")
	// Downloads are reads and stay allowed in readonly.
	cli(t, 0, "-s", ro, "cp", ":/etc/hostname", dir+"/")
	// Sensitive paths are denied like any read.
	r = cli(t, 1, "cp", hostAlias+":/etc/shadow", dir+"/")
	mustContain(t, r.stdout+r.stderr, "sensitive")
	if _, err := os.Stat(filepath.Join(dir, "shadow")); err == nil {
		t.Fatal("/etc/shadow was copied")
	}
}

var (
	fwdIDRe   = regexp.MustCompile(`^(f\d+) `)
	fwdBindRe = regexp.MustCompile(` [LR] (\S+) → `)
)

// openForward opens a forward and returns its id and bound address.
func openForward(t *testing.T, args ...string) (id, bind string) {
	t.Helper()
	r := cli(t, 0, append([]string{"forward"}, args...)...)
	id, bind = match(t, fwdIDRe, r.stdout), match(t, fwdBindRe, r.stdout)
	t.Cleanup(func() { runCLI(nil, "forward", "close", id) })
	return id, bind
}

func match(t *testing.T, re *regexp.Regexp, s string) string {
	t.Helper()
	m := re.FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("%s not found in %q", re, s)
	}
	return m[1]
}

// fwdInfo is the status of one forward as printed by forward list --json.
type fwdInfo struct {
	ID         string `json:"id"`
	State      string `json:"state"`
	Bind       string `json:"bind"`
	Reconnects int    `json:"reconnects"`
	Total      int    `json:"total"`
}

func waitForward(t *testing.T, id string, cond func(fwdInfo) bool) fwdInfo {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var last []fwdInfo
	for time.Now().Before(deadline) {
		r := cliJSON(t, 0, "forward", "list")
		last = nil
		_ = json.Unmarshal(r.Data, &last)
		for _, in := range last {
			if in.ID == id && cond(in) {
				return in
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("forward %s: condition not reached: %+v", id, last)
	return fwdInfo{}
}

// sshBanner reads the SSH banner through addr: the container's own sshd is
// the forward target, so no extra service is needed in the image.
func sshBanner(addr string) (string, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	return bufio.NewReader(c).ReadString('\n')
}

// killSSHSessions kills every root connection of sshd. A connection that
// only carries forwards has no session channel, so its process is titled
// "sshd: root" (no "@notty"): match both.
func killSSHSessions(t *testing.T) {
	t.Helper()
	out, err := exec.Command("docker", "exec", env.container, "sh", "-c",
		"for p in $(pgrep -f '^sshd: root'); do kill -9 $p; done; echo killed").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "killed") {
		t.Fatalf("kill sshd sessions: %v\n%s", err, out)
	}
}

// TestForwardLocalReconnects forwards a local port to the container's sshd,
// kills the SSH connection and expects the forward to come back on the same
// local port.
func TestForwardLocalReconnects(t *testing.T) {
	r := cli(t, 0, "forward", hostAlias, "0:localhost:22")
	mustContain(t, r.stdout, " up", "connect: 127.0.0.1:", "target ok")
	id, bind := match(t, fwdIDRe, r.stdout), match(t, fwdBindRe, r.stdout)
	t.Cleanup(func() { runCLI(nil, "forward", "close", id) })

	if line, err := sshBanner(bind); err != nil || !strings.HasPrefix(line, "SSH-2.0-") {
		t.Fatalf("banner %q, %v", line, err)
	}
	killSSHSessions(t)
	in := waitForward(t, id, func(i fwdInfo) bool { return i.State == "up" && i.Reconnects >= 1 })
	if in.Bind != bind {
		t.Fatalf("bind moved from %s to %s", bind, in.Bind)
	}
	if line, err := sshBanner(bind); err != nil || !strings.HasPrefix(line, "SSH-2.0-") {
		t.Fatalf("after reconnect: banner %q, %v", line, err)
	}
	list := cli(t, 0, "forward", "list", hostAlias)
	mustContain(t, list.stdout, id+" "+hostAlias+" L "+bind, "reconnects", "conns 0 (")

	cli(t, 0, "forward", "close", id)
	if _, err := net.DialTimeout("tcp", bind, time.Second); err == nil {
		t.Fatal("closed forward still listening")
	}
}

// TestForwardReverse exposes a local HTTP server inside the container.
func TestForwardReverse(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello-from-local")
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	_, lport, _ := net.SplitHostPort(l.Addr().String())

	id, bind := openForward(t, hostAlias, "-R", "0:127.0.0.1:"+lport)
	_, rport, _ := net.SplitHostPort(bind)
	curl := func() string {
		out, _ := exec.Command("docker", "exec", env.container, "curl", "-s", "--max-time", "5",
			fmt.Sprintf("http://127.0.0.1:%s/", rport)).CombinedOutput()
		return string(out)
	}
	if got := curl(); got != "hello-from-local" {
		t.Fatalf("curl through reverse forward: %q", got)
	}
	killSSHSessions(t)
	waitForward(t, id, func(i fwdInfo) bool { return i.State == "up" && i.Reconnects >= 1 })
	deadline := time.Now().Add(20 * time.Second)
	for got := curl(); got != "hello-from-local"; got = curl() {
		if time.Now().After(deadline) {
			t.Fatalf("reverse forward did not recover: %q", got)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func TestForwardReadonlyRefused(t *testing.T) {
	ro := openSession(t, "--ro")
	r := cli(t, 1, "-s", ro, "forward", "0:localhost:22")
	mustContain(t, r.stdout+r.stderr, "readonly")
}
