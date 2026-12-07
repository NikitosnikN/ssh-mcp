//go:build e2e

package e2e

import (
	"os"
	"strings"
	"testing"
)

// TestReadonlyPolicy needs the policy wired into the engine; until then
// readonly denies everything with "policy unavailable". Enable it with
// SSH_MCP_E2E_POLICY=1.
func TestReadonlyPolicy(t *testing.T) {
	if os.Getenv("SSH_MCP_E2E_POLICY") != "1" {
		t.Skip("set SSH_MCP_E2E_POLICY=1 once the policy is wired into the engine")
	}
	sid := openSession(t, "--ro")

	t.Run("allowed", func(t *testing.T) {
		r := cli(t, 0, "-s", sid, "run", "cat /etc/os-release")
		mustContain(t, r.stdout, "Ubuntu", "[guard: readonly")
		r = cli(t, 0, "-s", sid, "run", "ls /etc", "uname -a")
		mustContain(t, r.stdout, "passwd", "Linux")
	})

	denied := []string{
		"rm -rf /root/ro-victim",
		"touch /root/ro-new-file",
		"echo hacked > /root/ro-redirect",
		"echo hacked | tee /root/ro-tee",
		"cat /etc/os-release > /root/ro-copy",
	}
	for _, cmd := range denied {
		t.Run("deny "+cmd, func(t *testing.T) {
			r := cli(t, 1, "-s", sid, "run", cmd)
			mustContain(t, r.stdout, "denied")
		})
	}

	t.Run("nothing was written", func(t *testing.T) {
		out := remote(t, "ls /root | grep -E '^ro-' || echo clean")
		if strings.TrimSpace(out) != "clean" {
			t.Errorf("readonly session left files behind: %q", out)
		}
	})

	t.Run("whole batch denied when one command is denied", func(t *testing.T) {
		r := cli(t, 1, "-s", sid, "run", "echo should-not-run", "touch /root/ro-batch")
		mustNotContain(t, r.stdout, "\nshould-not-run")
		mustContain(t, r.stdout, "denied")
	})

	t.Run("per-call --ro on a standard session", func(t *testing.T) {
		cli(t, 0, "run", hostAlias, "cat /etc/hostname", "--ro")
		cli(t, 1, "run", hostAlias, "touch /root/ro-percall", "--ro")
	})

	t.Run("fs writes refused", func(t *testing.T) {
		body := "x"
		r := runCLI(&body, "-s", sid, "fs", "write", "/root/ro-fs")
		if r.code != 1 {
			t.Errorf("fs write in readonly: exit %d, want 1\n%s%s", r.code, r.stdout, r.stderr)
		}
	})

	// With bwrap the sandbox is a second line of defence: the filesystem
	// (including /tmp) is visible but read-only, and $TMPDIR is a private
	// tmpfs that never reaches the host.
	t.Run("bwrap sandbox", func(t *testing.T) {
		r := cli(t, 0, "-s", sid, "run", "true")
		if !strings.Contains(r.stdout, "ast+bwrap") {
			t.Skip("bwrap is not usable in this container (needs user namespaces)")
		}
		remote(t, "touch /tmp/e2e-sandbox-marker")
		defer remote(t, "rm -f /tmp/e2e-sandbox-marker")
		r = cli(t, 0, "-s", sid, "run", "ls /tmp")
		mustContain(t, r.stdout, "e2e-sandbox-marker")
		r = cli(t, 0, "-s", sid, "run", `echo scratch > "$TMPDIR/e2e-scratch" && cat "$TMPDIR/e2e-scratch"`)
		mustContain(t, r.stdout, "scratch")
		mustContain(t, remote(t, "ls /dev/shm/e2e-scratch 2>/dev/null || echo none"), "none")
	})

	t.Run("policy check", func(t *testing.T) {
		mustContain(t, cli(t, 0, "policy", "check", "cat /etc/os-release").stdout, "allow")
		// policy check only reports the verdict; it exits 0 either way.
		mustContain(t, cli(t, 0, "policy", "check", "rm -rf /").stdout, "deny")
	})
}
