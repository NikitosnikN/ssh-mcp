//go:build e2e

// Package e2e drives the real ssh-mcp binary against an sshd running in a
// Docker container. Run it with `make e2e` (needs docker).
package e2e

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// hostAlias is the config alias of the container (root login).
	hostAlias = "e2e"
	// userAlias logs in as the unprivileged user "e2e".
	userAlias = "e2euser"
)

// env is the shared fixture created by TestMain.
var env struct {
	dir        string // temp root
	bin        string // ssh-mcp binary
	cfgPath    string
	storageDir string
	auditFile  string
	url        string // server base URL
	container  string
	sshPort    int
	serverCmd  *exec.Cmd
	serverLog  *os.File
}

func TestMain(m *testing.M) {
	os.Exit(runMain(m))
}

func runMain(m *testing.M) (code int) {
	if _, err := exec.LookPath("docker"); err != nil {
		fmt.Println("e2e: docker not found, skipping")
		return 0
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		fmt.Println("e2e: docker daemon unavailable, skipping")
		return 0
	}
	if err := setup(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e setup failed:", err)
		teardown()
		return 1
	}
	defer teardown()
	return m.Run()
}

func setup() error {
	var err error
	if env.dir, err = os.MkdirTemp("", "ssh-mcp-e2e-"); err != nil {
		return err
	}
	env.storageDir = filepath.Join(env.dir, "storage")
	env.auditFile = filepath.Join(env.dir, "audit.jsonl")
	if err := os.MkdirAll(env.storageDir, 0o700); err != nil {
		return err
	}

	pub, priv, err := genKey(filepath.Join(env.dir, "id_ed25519"))
	if err != nil {
		return err
	}
	if err := startContainer(pub); err != nil {
		return err
	}
	if err := buildBinary(); err != nil {
		return err
	}
	if err := writeConfig(priv); err != nil {
		return err
	}
	for _, alias := range []string{hostAlias, userAlias} {
		if res := runCLI(nil, "trust", alias); res.code != 0 {
			return fmt.Errorf("ssh-mcp trust %s: exit %d: %s", alias, res.code, res.stderr)
		}
	}
	return startServer()
}

// genKey writes an ed25519 private key (OpenSSH format) and returns the
// authorized_keys line and the private key path.
func genKey(path string) (authorized, priv string, err error) {
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	blk, err := ssh.MarshalPrivateKey(privKey, "ssh-mcp-e2e")
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(blk), 0o600); err != nil {
		return "", "", err
	}
	sp, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		return "", "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))), path, nil
}

func startContainer(authorizedKey string) error {
	const image = "ssh-mcp-e2e-ubuntu:test"
	if out, err := exec.Command("docker", "build", "-t", image, "ubuntu").CombinedOutput(); err != nil {
		return fmt.Errorf("docker build: %v\n%s", err, out)
	}
	env.container = fmt.Sprintf("ssh-mcp-e2e-%d", os.Getpid())
	out, err := exec.Command("docker", "run", "-d", "--name", env.container,
		"-p", "127.0.0.1::22", "-e", "SSH_AUTHORIZED_KEY="+authorizedKey, image).CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker run: %v\n%s", err, out)
	}
	return resolvePort()
}

// resolvePort reads the published port and waits until sshd answers.
func resolvePort() error {
	var lastErr error
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		out, err := exec.Command("docker", "port", env.container, "22/tcp").Output()
		if err == nil {
			line := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
			if _, p, err := net.SplitHostPort(line); err == nil {
				if env.sshPort, err = strconv.Atoi(p); err == nil {
					if lastErr = sshdReady(env.sshPort); lastErr == nil {
						return nil
					}
				}
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	logs, _ := exec.Command("docker", "logs", env.container).CombinedOutput()
	return fmt.Errorf("sshd did not become ready: %v\n%s", lastErr, logs)
}

// sshdReady succeeds once the port serves an SSH banner.
func sshdReady(port int) error {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "SSH-") {
		return fmt.Errorf("unexpected banner %q", line)
	}
	return nil
}

func buildBinary() error {
	// SSH_MCP_E2E_BIN lets CI or a developer test a prebuilt binary.
	if p := os.Getenv("SSH_MCP_E2E_BIN"); p != "" {
		env.bin = p
		return nil
	}
	env.bin = filepath.Join(env.dir, "ssh-mcp")
	cmd := exec.Command("go", "build", "-o", env.bin, "./cmd/ssh-mcp")
	cmd.Dir = filepath.Join("..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build: %v\n%s", err, out)
	}
	return nil
}

func freeAddr() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}

func writeConfig(identity string) error {
	addr, err := freeAddr()
	if err != nil {
		return err
	}
	env.url = "http://" + addr
	env.cfgPath = filepath.Join(env.dir, "config.yaml")
	cfg := fmt.Sprintf(`defaults:
  command_timeout: 30s
  connect_timeout: 15s
  storage:
    dir: %[1]s
hosts:
  %[2]s:
    address: 127.0.0.1
    port: %[3]d
    user: root
    identity: %[4]s
    known_hosts: %[5]s
  %[8]s:
    address: 127.0.0.1
    port: %[3]d
    user: e2e
    identity: %[4]s
    known_hosts: %[5]s
http:
  listen: %[6]s
audit:
  file: %[7]s
`, env.storageDir, hostAlias, env.sshPort, identity, filepath.Join(env.dir, "known_hosts"), addr, env.auditFile, userAlias)
	return os.WriteFile(env.cfgPath, []byte(cfg), 0o600)
}

// cliEnv is the environment of every ssh-mcp invocation. HOME is isolated so
// nothing leaks to or from the developer's real ~/.ssh and state dir.
func cliEnv(extra []string) []string {
	e := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + filepath.Join(env.dir, "home"),
		"SSH_MCP_CONFIG=" + env.cfgPath,
		"SSH_MCP_URL=" + env.url,
		"SSH_MCP_NO_AUTOSTART=1",
	}
	return append(e, extra...)
}

func startServer() error {
	if err := os.MkdirAll(filepath.Join(env.dir, "home"), 0o700); err != nil {
		return err
	}
	var err error
	if env.serverLog, err = os.Create(filepath.Join(env.dir, "server.log")); err != nil {
		return err
	}
	cmd := exec.Command(env.bin, "serve", "--config", env.cfgPath, "--listen", strings.TrimPrefix(env.url, "http://"))
	cmd.Env = cliEnv(nil)
	cmd.Stdout, cmd.Stderr = env.serverLog, env.serverLog
	if err := cmd.Start(); err != nil {
		return err
	}
	env.serverCmd = cmd
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", strings.TrimPrefix(env.url, "http://"), time.Second); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("server did not start; log: %s", env.serverLog.Name())
}

func teardown() {
	if env.serverCmd != nil && env.serverCmd.Process != nil {
		_ = env.serverCmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _ = env.serverCmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = env.serverCmd.Process.Kill()
		}
	}
	if env.container != "" {
		_ = exec.Command("docker", "rm", "-f", env.container).Run()
	}
	if env.dir != "" {
		if os.Getenv("SSH_MCP_E2E_KEEP") != "" {
			fmt.Println("e2e: keeping", env.dir)
			return
		}
		_ = os.RemoveAll(env.dir)
	}
}
