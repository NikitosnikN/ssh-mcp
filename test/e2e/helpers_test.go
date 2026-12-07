//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// result is the outcome of one ssh-mcp invocation.
type result struct {
	code           int
	stdout, stderr string
}

// resp mirrors core.Response as printed by --json.
type resp struct {
	Text    string          `json:"text"`
	Data    json.RawMessage `json:"data"`
	IsError bool            `json:"is_error"`
	Failed  bool            `json:"failed"`
	Confirm *struct {
		Token   string `json:"token"`
		Reason  string `json:"reason"`
		Command string `json:"command"`
	} `json:"confirm"`
}

// runCLI execs the ssh-mcp binary. stdin may be nil.
func runCLI(stdin *string, args ...string) result {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, env.bin, args...)
	cmd.Env = cliEnv(nil)
	if stdin != nil {
		cmd.Stdin = strings.NewReader(*stdin)
	}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		code = ee.ExitCode()
	default:
		code = -1
		se.WriteString(err.Error())
	}
	return result{code: code, stdout: so.String(), stderr: se.String()}
}

// cli runs the CLI and fails the test when the exit code differs from want.
func cli(t *testing.T, want int, args ...string) result {
	t.Helper()
	r := runCLI(nil, args...)
	if r.code != want {
		t.Fatalf("ssh-mcp %v: exit %d, want %d\nstdout:\n%s\nstderr:\n%s", args, r.code, want, r.stdout, r.stderr)
	}
	return r
}

// cliJSON runs the CLI with --json and decodes the response.
func cliJSON(t *testing.T, want int, args ...string) resp {
	t.Helper()
	r := cli(t, want, append([]string{"--json"}, args...)...)
	var out resp
	if err := json.Unmarshal([]byte(strings.TrimSpace(r.stdout)), &out); err != nil {
		t.Fatalf("ssh-mcp %v: invalid JSON: %v\n%s", args, err, r.stdout)
	}
	return out
}

func mustContain(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Errorf("output missing %q:\n%s", sub, s)
		}
	}
}

func mustNotContain(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			t.Errorf("output unexpectedly contains %q:\n%s", sub, s)
		}
	}
}

var (
	sessionRe = regexp.MustCompile(`opened (s[a-z0-9]+)`)
	outIDRe   = regexp.MustCompile(`\[out:(o\d+)\]`)
	jobIDRe   = regexp.MustCompile(`job (j\d+) started`)
)

// openSession opens a fresh session on the e2e host and closes it on cleanup.
func openSession(t *testing.T, extra ...string) string {
	t.Helper()
	args := append([]string{"session", "open", hostAlias}, extra...)
	r := cli(t, 0, args...)
	m := sessionRe.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("no session id in %q", r.stdout)
	}
	sid := m[1]
	t.Cleanup(func() { runCLI(nil, "session", "close", sid) })
	return sid
}

// remote runs a shell command on the host (default session) and returns the
// trimmed stdout; used to prepare and verify state.
func remote(t *testing.T, cmd string) string {
	t.Helper()
	// Test setup commands may hit the standard-mode denylist (e.g. rm -rf
	// of a shallow path), so they are confirmed up front.
	r := cliJSON(t, 0, "run", hostAlias, cmd, "--raw", "--yes")
	return strings.TrimSpace(stripHeader(r.Text))
}

// stripHeader drops the header and tag lines of a rendered single result.
func stripHeader(text string) string {
	lines := strings.Split(text, "\n")
	var keep []string
	for _, l := range lines {
		if strings.HasPrefix(l, "["+"1 ") || strings.HasPrefix(l, hostAlias+" ") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, "\n")
}

// waitGone waits until path no longer exists.
func waitGone(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s still exists", path)
}
