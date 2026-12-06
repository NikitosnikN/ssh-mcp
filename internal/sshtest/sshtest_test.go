package sshtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func dial(t *testing.T, s *Server) *ssh.Client {
	t.Helper()
	c, err := s.Dial()
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// run executes cmd and returns stdout, stderr and the exit code.
func run(t *testing.T, c *ssh.Client, cmd string, stdin string) (string, string, int) {
	t.Helper()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()
	var out, errb bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errb
	if stdin != "" {
		sess.Stdin = strings.NewReader(stdin)
	}
	err = sess.Run(cmd)
	code := 0
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitStatus()
	} else if err != nil {
		t.Fatalf("run %q: %v", cmd, err)
	}
	return out.String(), errb.String(), code
}

func TestAccessors(t *testing.T) {
	s := New(t)
	if s.Host() != "127.0.0.1" || s.Port() == 0 || s.Addr() != net.JoinHostPort(s.Host(), itoa(s.Port())) {
		t.Fatalf("bad addr: %s %s %d", s.Addr(), s.Host(), s.Port())
	}
	if s.User() != "tester" {
		t.Fatalf("user = %q", s.User())
	}
	st, err := os.Stat(s.ClientKeyFile())
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v", st.Mode().Perm())
	}
	raw, _ := os.ReadFile(s.ClientKeyFile())
	if !strings.HasPrefix(string(raw), "-----BEGIN OPENSSH PRIVATE KEY-----") {
		t.Fatalf("not OpenSSH PEM: %.40s", raw)
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), s.ClientSigner().PublicKey().Marshal()) {
		t.Fatal("key file does not match ClientSigner")
	}
	if s.Root() == "" {
		t.Fatal("empty root")
	}
	if _, err := os.Stat(s.Root()); err != nil {
		t.Fatal(err)
	}
	h := s.ConfigHost()
	if h.Address != s.Host() || h.Port != s.Port() || h.User != s.User() {
		t.Fatalf("ConfigHost = %+v", h)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestKnownHostsFile(t *testing.T) {
	s := New(t)
	cb, err := knownhosts.New(s.KnownHostsFile())
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.ClientConfig()
	cfg.HostKeyCallback = cb
	c, err := ssh.Dial("tcp", s.Addr(), cfg)
	if err != nil {
		t.Fatalf("dial with known_hosts: %v", err)
	}
	_ = c.Close()

	// A different server (different host key) must be rejected with that file.
	other := New(t)
	cfg2 := other.ClientConfig()
	cb2, _ := knownhosts.New(s.KnownHostsFile())
	cfg2.HostKeyCallback = cb2
	if c, err := ssh.Dial("tcp", other.Addr(), cfg2); err == nil {
		_ = c.Close()
		t.Fatal("expected host key rejection")
	}
}

func TestAuthOnlyClientKey(t *testing.T) {
	s := New(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	wrong, _ := ssh.NewSignerFromKey(priv)

	cfg := s.ClientConfig()
	cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(wrong)}
	if c, err := ssh.Dial("tcp", s.Addr(), cfg); err == nil {
		_ = c.Close()
		t.Fatal("wrong key accepted")
	}
	cfg = s.ClientConfig()
	cfg.User = "root"
	if c, err := ssh.Dial("tcp", s.Addr(), cfg); err == nil {
		_ = c.Close()
		t.Fatal("wrong user accepted")
	}
	cfg = s.ClientConfig()
	cfg.Auth = []ssh.AuthMethod{ssh.Password("x")}
	if c, err := ssh.Dial("tcp", s.Addr(), cfg); err == nil {
		_ = c.Close()
		t.Fatal("password accepted")
	}
}

func TestExecDefault(t *testing.T) {
	s := New(t)
	c := dial(t, s)

	tests := []struct {
		name, cmd, stdin string
		out, err         string
		code             int
	}{
		{"stdout", "echo hello", "", "hello\n", "", 0},
		{"stderr", "echo oops >&2", "", "", "oops\n", 0},
		{"exit code", "exit 42", "", "", "", 42},
		{"both", "echo a; echo b >&2; exit 3", "", "a\n", "b\n", 3},
		{"stdin", "cat", "ping", "ping", "", 0},
		{"stdin wc", "wc -c | tr -d ' '", "12345", "5\n", "", 0},
		{"cwd is root", "pwd -P", "", s.Root() + "\n", "", 0},
		{"home", "printf %s \"$HOME\"", "", s.Root(), "", 0},
		{"trailer", "cd -- /tmp && true\nfalse\n__rc=$?; printf '\\036SSHMCP %s\\036' \"$PWD\" >&2; exit $__rc", "", "", "\x1eSSHMCP /tmp\x1e", 1},
		{"not found", "definitely-not-a-command-xyz", "", "", "", 127},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, errb, code := run(t, c, tc.cmd, tc.stdin)
			if code != tc.code {
				t.Errorf("exit = %d, want %d", code, tc.code)
			}
			if out != tc.out {
				t.Errorf("stdout = %q, want %q", out, tc.out)
			}
			if tc.err != "" && errb != tc.err {
				t.Errorf("stderr = %q, want %q", errb, tc.err)
			}
		})
	}
	if s.ExecCount() != len(tests) {
		t.Errorf("ExecCount = %d, want %d", s.ExecCount(), len(tests))
	}
	cmds := s.Commands()
	if cmds[0] != "echo hello" || len(cmds) != len(tests) {
		t.Errorf("Commands = %q", cmds)
	}
}

func TestExecEnvRequest(t *testing.T) {
	s := New(t)
	c := dial(t, s)
	sess, _ := c.NewSession()
	defer sess.Close()
	_ = sess.Setenv("FOO", "bar")
	out, err := sess.Output(`printf %s "$FOO"`)
	if err != nil || string(out) != "bar" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestParallelExecs(t *testing.T) {
	s := New(t)
	c := dial(t, s)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, _, code := run(t, c, "sleep 0.2; echo ok", "")
			if out != "ok\n" || code != 0 {
				t.Errorf("out=%q code=%d", out, code)
			}
		}()
	}
	wg.Wait()
	if s.ConnCount() != 1 {
		t.Errorf("ConnCount = %d", s.ConnCount())
	}
}

func TestCustomHandler(t *testing.T) {
	s := New(t, WithHandler(func(e Exec) int {
		_, _ = io.WriteString(e.Stdout, "fake:"+e.Command)
		_, _ = io.WriteString(e.Stderr, "warn")
		in, _ := io.ReadAll(e.Stdin)
		_, _ = e.Stdout.Write(in)
		return 7
	}))
	c := dial(t, s)
	out, errb, code := run(t, c, "anything", "IN")
	if out != "fake:anythingIN" || errb != "warn" || code != 7 {
		t.Fatalf("out=%q err=%q code=%d", out, errb, code)
	}
}

func TestSignalForwardedToProcessGroup(t *testing.T) {
	s := New(t)
	c := dial(t, s)
	sess, _ := c.NewSession()
	defer sess.Close()
	pidFile := filepath.Join(s.Root(), "pid")
	// A child of the shell must die too (process group delivery).
	if err := sess.Start("sleep 30 & echo $! > pid; wait"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pid file", func() bool { b, _ := os.ReadFile(pidFile); return len(b) > 1 })
	start := time.Now()
	if err := sess.Signal(ssh.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err := sess.Wait()
	var ee *ssh.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("wait err = %v", err)
	}
	if ee.Signal() != "TERM" {
		t.Errorf("signal = %q (status %d)", ee.Signal(), ee.ExitStatus())
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("TERM took %v", time.Since(start))
	}
	pidB, _ := os.ReadFile(pidFile)
	waitFor(t, "child gone", func() bool { return !processAlive(strings.TrimSpace(string(pidB))) })
	waitFor(t, "no running", func() bool { return s.RunningExecs() == 0 })
}

func TestChannelCloseKillsProcess(t *testing.T) {
	s := New(t)
	c := dial(t, s)
	sess, _ := c.NewSession()
	pidFile := filepath.Join(s.Root(), "pid2")
	if err := sess.Start("echo $$ > pid2; exec sleep 30"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pid file", func() bool { b, _ := os.ReadFile(pidFile); return len(b) > 1 })
	pidB, _ := os.ReadFile(pidFile)
	pid := strings.TrimSpace(string(pidB))
	if !processAlive(pid) {
		t.Fatal("process not running")
	}
	_ = sess.Close()
	waitFor(t, "process killed", func() bool { return !processAlive(pid) })
}

func TestConnectionDropKillsProcess(t *testing.T) {
	s := New(t)
	c := dial(t, s)
	sess, _ := c.NewSession()
	pidFile := filepath.Join(s.Root(), "pid3")
	if err := sess.Start("echo $$ > pid3; exec sleep 30"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pid file", func() bool { b, _ := os.ReadFile(pidFile); return len(b) > 1 })
	pidB, _ := os.ReadFile(pidFile)
	s.DropConnections()
	waitFor(t, "process killed", func() bool { return !processAlive(strings.TrimSpace(string(pidB))) })
	if err := sess.Wait(); err == nil {
		t.Fatal("expected error from dropped session")
	}
}

func TestMaxSessions(t *testing.T) {
	s := New(t, WithMaxSessions(2), WithHandler(func(e Exec) int {
		<-e.Context.Done()
		return 0
	}))
	c := dial(t, s)
	var open []*ssh.Session
	for i := 0; i < 2; i++ {
		sess, err := c.NewSession()
		if err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
		if err := sess.Start("x"); err != nil {
			t.Fatal(err)
		}
		open = append(open, sess)
	}
	_, err := c.NewSession()
	var oce *ssh.OpenChannelError
	if !errors.As(err, &oce) || oce.Reason != ssh.ResourceShortage {
		t.Fatalf("err = %v, want ResourceShortage", err)
	}
	// Freeing a slot lets the next open succeed (the slot is released when
	// the handler finishes).
	_ = open[0].Signal(ssh.SIGTERM)
	_ = open[0].Wait()
	waitFor(t, "slot free", func() bool {
		sess, err := c.NewSession()
		if err != nil {
			return false
		}
		_ = sess.Close()
		return true
	})
	// A second connection has its own budget.
	c2 := dial(t, s)
	sess, err := c2.NewSession()
	if err != nil {
		t.Fatalf("second conn: %v", err)
	}
	_ = sess.Close()
}

func TestKeepalive(t *testing.T) {
	s := New(t)
	c := dial(t, s)
	ok, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if s.KeepaliveCount() != 1 {
		t.Fatalf("KeepaliveCount = %d", s.KeepaliveCount())
	}
	// Unknown global requests are refused, not fatal.
	ok, _, err = c.SendRequest("bogus@example.com", true, nil)
	if err != nil || ok {
		t.Fatalf("bogus: ok=%v err=%v", ok, err)
	}

	s.PauseKeepalive(true)
	done := make(chan struct{})
	go func() { _, _, _ = c.SendRequest("keepalive@openssh.com", true, nil); close(done) }()
	select {
	case <-done:
		t.Fatal("paused keepalive was answered")
	case <-time.After(200 * time.Millisecond):
	}
	s.PauseKeepalive(false)
	_ = c.Close()
	<-done
}

func TestDropConnectionsAndCounters(t *testing.T) {
	s := New(t)
	c1, c2 := dial(t, s), dial(t, s)
	waitFor(t, "2 active", func() bool { return s.ActiveConns() == 2 })
	if s.ConnCount() != 2 {
		t.Fatalf("ConnCount = %d", s.ConnCount())
	}
	s.DropConnections()
	waitFor(t, "0 active", func() bool { return s.ActiveConns() == 0 })
	for _, c := range []*ssh.Client{c1, c2} {
		if _, _, err := c.SendRequest("keepalive@openssh.com", true, nil); err == nil {
			t.Fatal("expected error on dropped conn")
		}
	}
	// Server keeps accepting.
	c3 := dial(t, s)
	if out, _, _ := run(t, c3, "echo again", ""); out != "again\n" {
		t.Fatalf("out = %q", out)
	}
	if s.ConnCount() != 3 || s.ActiveConns() != 1 {
		t.Fatalf("ConnCount=%d ActiveConns=%d", s.ConnCount(), s.ActiveConns())
	}

	s.RefuseConnections(true)
	if c, err := s.Dial(); err == nil {
		_ = c.Close()
		t.Fatal("expected refused connection")
	}
	s.RefuseConnections(false)
	dial(t, s)
}

func TestSFTP(t *testing.T) {
	s := New(t, WithSFTP())
	c := dial(t, s)
	cl, err := sftp.NewClient(c)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	f, err := cl.Create(filepath.Join(s.Root(), "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("sftp data"))
	_ = f.Close()
	if b, _ := os.ReadFile(filepath.Join(s.Root(), "hello.txt")); string(b) != "sftp data" {
		t.Fatalf("file = %q", b)
	}
	// Relative paths resolve against Root().
	g, err := cl.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(g)
	_ = g.Close()
	if string(b) != "sftp data" {
		t.Fatalf("read = %q", b)
	}
	// And the exec side sees the same filesystem.
	if out, _, _ := run(t, c, "cat hello.txt", ""); out != "sftp data" {
		t.Fatalf("exec cat = %q", out)
	}
}

func TestSFTPDisabledByDefault(t *testing.T) {
	s := New(t)
	if _, err := sftp.NewClient(dial(t, s)); err == nil {
		t.Fatal("sftp should be refused without WithSFTP")
	}
}

func TestLatency(t *testing.T) {
	s := New(t, WithLatency(150*time.Millisecond))
	c := dial(t, s)
	start := time.Now()
	run(t, c, "true", "")
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("took only %v", d)
	}
}

func TestPortForward(t *testing.T) {
	inner := New(t)
	jump := New(t, WithPortForward())
	jc := dial(t, jump)
	conn, err := jc.Dial("tcp", inner.Addr())
	if err != nil {
		t.Fatal(err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, inner.Addr(), inner.ClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	c := ssh.NewClient(cc, chans, reqs)
	defer c.Close()
	if out, _, _ := run(t, c, "echo via-jump", ""); out != "via-jump\n" {
		t.Fatalf("out = %q", out)
	}
	if jump.ForwardCount() != 1 {
		t.Fatalf("ForwardCount = %d", jump.ForwardCount())
	}

	// Disabled by default.
	if _, err := dial(t, inner).Dial("tcp", jump.Addr()); err == nil {
		t.Fatal("forwarding should be prohibited by default")
	}
}

func TestCloseIsIdempotentAndStopsEverything(t *testing.T) {
	s := New(t)
	c := dial(t, s)
	sess, _ := c.NewSession()
	if err := sess.Start("sleep 30"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "running", func() bool { return s.RunningExecs() == 1 })
	s.Close()
	s.Close()
	if s.RunningExecs() != 0 || s.ActiveConns() != 0 {
		t.Fatalf("running=%d active=%d", s.RunningExecs(), s.ActiveConns())
	}
	if _, err := s.Dial(); err == nil {
		t.Fatal("listener still open")
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func processAlive(pid string) bool {
	n, err := strconv.Atoi(pid)
	if err != nil || n <= 0 {
		return false
	}
	return syscall.Kill(n, 0) == nil
}

func TestIgnoreSignalsAndCloseLeaveProcessRunning(t *testing.T) {
	s := New(t, WithIgnoreSignals())
	c := dial(t, s)
	sess, _ := c.NewSession()
	pidFile := filepath.Join(s.Root(), "pid4")
	if err := sess.Start("echo $$ > pid4; exec sleep 30"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "pid file", func() bool { b, _ := os.ReadFile(pidFile); return len(b) > 1 })
	pid := strings.TrimSpace(string(mustRead(t, pidFile)))
	p, _ := strconv.Atoi(pid)
	t.Cleanup(func() { _ = syscall.Kill(-p, syscall.SIGKILL) })

	if err := sess.Signal(ssh.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = sess.Close()
	waitFor(t, "channel gone", func() bool { return s.RunningExecs() == 0 })
	time.Sleep(200 * time.Millisecond)
	if !processAlive(pid) {
		t.Fatal("process was killed although signals must be ignored")
	}
	// Still killable through another channel, like on a real host.
	if _, _, code := run(t, c, "kill -TERM -- -"+pid, ""); code != 0 {
		t.Fatalf("kill via second channel: %d", code)
	}
	waitFor(t, "process killed", func() bool { return !processAlive(pid) })
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
