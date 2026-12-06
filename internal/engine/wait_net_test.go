package engine

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func freePortNum(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// needBash skips tests that rely on bash's /dev/tcp (the wait script uses it
// when ss is missing and for tcp conditions).
func needBash(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
}

func TestWaitPortAndTCP(t *testing.T) {
	needBash(t)
	e := newEnv(t, nil)
	port := freePortNum(t)

	// Nothing listens yet: the wait times out and says "closed".
	resp := e.wait(core.WaitRequest{
		For:     []core.WaitCond{{Port: port}, {TCP: "127.0.0.1:" + strconv.Itoa(port)}},
		Timeout: "1s", Interval: "200ms",
	})
	if !resp.Failed {
		t.Fatalf("closed port reported as met:\n%s", resp.Text)
	}
	contains(t, resp.Text, "✗ port "+strconv.Itoa(port)+": closed", "refused")

	// Open it after a delay.
	l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Skipf("port taken: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	resp = e.wait(core.WaitRequest{
		For:     []core.WaitCond{{Port: port}, {TCP: "127.0.0.1:" + strconv.Itoa(port)}},
		Timeout: "10s", Interval: "200ms",
	})
	if resp.Failed {
		t.Fatalf("open port not seen:\n%s", resp.Text)
	}
	contains(t, resp.Text, "✓ port "+strconv.Itoa(port), "✓ tcp 127.0.0.1:"+strconv.Itoa(port))

	// absent: wait for the port to go away.
	_ = l.Close()
	resp = e.wait(core.WaitRequest{For: []core.WaitCond{{Port: port, Absent: true}}, Timeout: "10s", Interval: "200ms"})
	if resp.Failed {
		t.Fatalf("closed port not seen as absent:\n%s", resp.Text)
	}
	contains(t, resp.Text, "✓ port "+strconv.Itoa(port)+" absent")
}

func TestWaitHTTP(t *testing.T) {
	needBash(t)
	for _, tool := range []string{"python3", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "health"), []byte("status: all good\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(freePortNum(t))
	srv := exec.Command("python3", "-m", "http.server", port, "--bind", "127.0.0.1")
	srv.Dir = dir
	if err := srv.Start(); err != nil {
		t.Skipf("cannot start http.server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })

	e := newEnv(t, nil)
	base := "http://127.0.0.1:" + port
	resp := e.wait(core.WaitRequest{
		For: []core.WaitCond{
			{HTTP: base + "/health"},
			{HTTP: base + "/health", Status: 200, Contains: "all good"},
			{HTTP: base + "/nope", Status: 404},
		},
		Timeout: "20s", Interval: "200ms",
	})
	if resp.Failed {
		t.Fatalf("http conditions not met:\n%s", resp.Text)
	}
	contains(t, resp.Text, "wait ok", "✓ "+base+"/health 200", "✓ "+base+"/nope 404")

	resp = e.wait(core.WaitRequest{
		For:     []core.WaitCond{{HTTP: base + "/health", Contains: "absent text"}, {HTTP: base + "/nope"}},
		Timeout: "1s", Interval: "200ms",
	})
	if !resp.Failed {
		t.Fatalf("expected a timeout:\n%s", resp.Text)
	}
	contains(t, resp.Text, "✗ "+base+"/health: 200 (no match)", "✗ "+base+"/nope: 404")

	// Wait until the server goes away.
	_ = srv.Process.Kill()
	_ = srv.Wait()
	resp = e.wait(core.WaitRequest{For: []core.WaitCond{{HTTP: base + "/health"}}, Timeout: "1s", Interval: "200ms"})
	contains(t, resp.Text, "✗", "000")
}

func TestWaitServiceWithoutSystemd(t *testing.T) {
	if _, err := exec.LookPath("systemctl"); err == nil {
		t.Skip("host has systemctl")
	}
	e := newEnv(t, nil)
	resp := e.wait(core.WaitRequest{For: []core.WaitCond{{Service: "nginx"}}, Timeout: "1s", Interval: "200ms"})
	contains(t, resp.Text, "✗ service nginx: systemctl missing")
}
