//go:build e2e

package e2e

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestReconnectAfterSSHDeath kills every sshd connection in the container
// (the listener survives) and expects the next call on the same session to
// transparently reconnect, keeping cwd.
func TestReconnectAfterSSHDeath(t *testing.T) {
	sid := openSession(t)
	cli(t, 0, "-s", sid, "run", "cd /etc")
	mustContain(t, cli(t, 0, "-s", sid, "run", "pwd").stdout, "/etc")

	// Kill the per-connection sshd processes, not the listener (pid 1).
	out, err := exec.Command("docker", "exec", env.container, "sh", "-c",
		"for p in $(pgrep -f '[s]shd: root@'); do kill -9 $p; done; echo killed").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "killed") {
		t.Fatalf("kill sshd sessions: %v\n%s", err, out)
	}
	time.Sleep(500 * time.Millisecond)

	var last result
	for attempt := 0; attempt < 5; attempt++ {
		last = runCLI(nil, "-s", sid, "run", "pwd")
		if last.code == 0 {
			break
		}
		time.Sleep(time.Second)
	}
	if last.code != 0 {
		t.Fatalf("session did not recover after sshd death: exit %d\n%s%s", last.code, last.stdout, last.stderr)
	}
	mustContain(t, last.stdout, "/etc")
}
