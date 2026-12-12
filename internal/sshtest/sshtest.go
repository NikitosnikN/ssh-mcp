// Package sshtest provides an in-process SSH server for tests.
//
// By default exec requests run for real with `bash -c <cmd>` on the local
// machine inside a per-server temporary "remote root" directory, so wrapper
// scripts (cd/export/printf trailers) behave like on a real host. A custom
// handler can be installed with WithHandler to script fake responses.
package sshtest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
)

// DefaultMaxSessions mirrors sshd's MaxSessions default.
const DefaultMaxSessions = 10

// Exec describes one exec request handed to a custom handler.
type Exec struct {
	Command string
	// Env holds variables sent with "env" requests (name=value).
	Env    []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	// Context is cancelled when the client closes the channel, the connection
	// drops, the server shuts down, or a terminating signal (TERM, KILL, INT,
	// HUP, QUIT) arrives.
	Context context.Context
	// Signals delivers the names (without the SIG prefix, e.g. "TERM") of
	// signal requests sent by the client. It is buffered; overflow is dropped.
	Signals <-chan string

	// closed is cancelled only when the channel/connection goes away (not on
	// signals); the default handler uses it to kill the process group.
	closed     context.Context
	exitSignal *string
}

// SetExitSignal makes the server report the command as killed by the named
// signal (exit-signal request) instead of sending an exit status.
func (e Exec) SetExitSignal(name string) {
	if e.exitSignal != nil {
		*e.exitSignal = name
	}
}

// Option configures a Server.
type Option func(*settings)

type settings struct {
	handler     func(Exec) int
	maxSessions int
	sftp        bool
	forward     bool
	latency     time.Duration
	user        string
	ignoreSig   bool
	password    string
	kbdint      string
	noPublicKey bool
}

// WithHandler replaces the default bash handler. The returned value is the
// exit status.
func WithHandler(h func(Exec) int) Option { return func(s *settings) { s.handler = h } }

// WithMaxSessions limits concurrently open session channels per connection;
// extra opens are rejected with ResourceShortage like sshd does. n <= 0 means
// unlimited. The default is DefaultMaxSessions.
func WithMaxSessions(n int) Option { return func(s *settings) { s.maxSessions = n } }

// WithSFTP enables the sftp subsystem, served by pkg/sftp over the real
// filesystem (relative paths resolve against Root()).
func WithSFTP() Option { return func(s *settings) { s.sftp = true } }

// WithPortForward enables direct-tcpip channels (used by ProxyJump and
// ssh -L style tunnels) and tcpip-forward requests (ssh -R style tunnels,
// listening on 127.0.0.1 whatever bind address is asked for).
func WithPortForward() Option { return func(s *settings) { s.forward = true } }

// WithLatency delays every channel open and exec start by d.
func WithLatency(d time.Duration) Option { return func(s *settings) { s.latency = d } }

// WithUser overrides the accepted user name (default "tester").
func WithUser(u string) Option { return func(s *settings) { s.user = u } }

// WithIgnoreSignals mimics OpenSSH serving root: "signal" requests are
// acknowledged but ignored, and closing a channel does not kill the running
// command (it is simply abandoned). Use it to test kill paths that must not
// rely on SSH signals.
func WithIgnoreSignals() Option { return func(s *settings) { s.ignoreSig = true } }

// WithPassword enables password authentication for the accepted user. Public
// key authentication keeps working unless WithoutPublicKey is also given.
func WithPassword(pw string) Option { return func(s *settings) { s.password = pw } }

// WithKeyboardInteractive enables keyboard-interactive authentication with a
// single "Password: " prompt (echo off) whose answer must equal pw.
func WithKeyboardInteractive(pw string) Option { return func(s *settings) { s.kbdint = pw } }

// WithoutPublicKey disables public key authentication.
func WithoutPublicKey() Option { return func(s *settings) { s.noPublicKey = true } }

// Server is a running in-process SSH server.
type Server struct {
	tb  testing.TB
	set settings
	ln  net.Listener
	cfg *ssh.ServerConfig

	hostKey        ssh.Signer
	clientSigner   ssh.Signer
	clientKeyFile  string
	knownHostsFile string
	root           string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once

	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	connCount int
	commands  []string

	running        atomic.Int32
	keepalives     atomic.Int64
	forwards       atomic.Int64
	pauseKeepalive atomic.Bool
	refuse         atomic.Bool
}

// New starts a server on 127.0.0.1:0 and registers its shutdown with
// t.Cleanup.
func New(t testing.TB, opts ...Option) *Server {
	t.Helper()
	s := &Server{tb: t, set: settings{maxSessions: DefaultMaxSessions, user: "tester"}, conns: map[net.Conn]struct{}{}}
	for _, o := range opts {
		o(&s.set)
	}
	dir := t.TempDir()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	s.hostKey, err = ssh.NewSignerFromKey(hostPriv)
	must(t, err)
	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	s.clientSigner, err = ssh.NewSignerFromKey(clientPriv)
	must(t, err)

	block, err := ssh.MarshalPrivateKey(clientPriv, "sshtest")
	must(t, err)
	s.clientKeyFile = filepath.Join(dir, "id_ed25519")
	must(t, os.WriteFile(s.clientKeyFile, pem.EncodeToMemory(block), 0o600))

	root, err := filepath.EvalSymlinks(dir)
	must(t, err)
	s.root = filepath.Join(root, "remote-root")
	must(t, os.MkdirAll(s.root, 0o755))

	clientPub := s.clientSigner.PublicKey().Marshal()
	user := s.set.user
	s.cfg = &ssh.ServerConfig{
		// A developer's ssh-agent may offer many keys before the right one;
		// every probe counts as a failed attempt, so be generous.
		MaxAuthTries: 100,
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == user && bytes.Equal(key.Marshal(), clientPub) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("sshtest: unauthorized %s", c.User())
		},
	}
	if s.set.noPublicKey {
		s.cfg.PublicKeyCallback = nil
	}
	if pw := s.set.password; pw != "" {
		s.cfg.PasswordCallback = func(c ssh.ConnMetadata, got []byte) (*ssh.Permissions, error) {
			if c.User() == user && subtle.ConstantTimeCompare(got, []byte(pw)) == 1 {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("sshtest: bad password for %s", c.User())
		}
	}
	if pw := s.set.kbdint; pw != "" {
		s.cfg.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, ch ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := ch(c.User(), "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if c.User() == user && len(answers) == 1 && subtle.ConstantTimeCompare([]byte(answers[0]), []byte(pw)) == 1 {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("sshtest: bad keyboard-interactive answer for %s", c.User())
		}
	}
	s.cfg.AddHostKey(s.hostKey)

	s.ln, err = net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	s.knownHostsFile = filepath.Join(dir, "known_hosts")
	line := knownhosts.Line([]string{knownhosts.Normalize(s.Addr())}, s.hostKey.PublicKey()) + "\n"
	must(t, os.WriteFile(s.knownHostsFile, []byte(line), 0o600))

	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(s.Close)
	return s
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("sshtest: %v", err)
	}
}

// Addr returns "127.0.0.1:port".
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Host returns "127.0.0.1".
func (s *Server) Host() string { return "127.0.0.1" }

// Port returns the TCP port.
func (s *Server) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// User returns the only accepted user name.
func (s *Server) User() string { return s.set.user }

// Root returns the working directory (and HOME) of the default handler.
func (s *Server) Root() string { return s.root }

// ClientSigner returns the only accepted client key.
func (s *Server) ClientSigner() ssh.Signer { return s.clientSigner }

// ClientKeyFile returns the path of the client private key (OpenSSH PEM, 0600).
func (s *Server) ClientKeyFile() string { return s.clientKeyFile }

// HostKey returns the server's public host key.
func (s *Server) HostKey() ssh.PublicKey { return s.hostKey.PublicKey() }

// KnownHostsFile returns a known_hosts file containing the server's host key.
func (s *Server) KnownHostsFile() string { return s.knownHostsFile }

// ClientConfig returns a ready-to-use client configuration that trusts the
// server's host key.
func (s *Server) ClientConfig() *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            s.set.user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(s.clientSigner)},
		HostKeyCallback: ssh.FixedHostKey(s.HostKey()),
		Timeout:         5 * time.Second,
	}
}

// Dial opens a client connection with ClientConfig.
func (s *Server) Dial() (*ssh.Client, error) {
	return ssh.Dial("tcp", s.Addr(), s.ClientConfig())
}

// ConfigHost returns a config.Host entry pointing at the server.
func (s *Server) ConfigHost() config.Host {
	return config.Host{
		Address:    s.Host(),
		Port:       s.Port(),
		User:       s.set.user,
		Identity:   s.clientKeyFile,
		KnownHosts: s.knownHostsFile,
	}
}

// ExecCount returns the number of exec requests received.
func (s *Server) ExecCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.commands)
}

// Commands returns the exec command lines received, in order.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

// RunningExecs returns the number of exec handlers currently running.
func (s *Server) RunningExecs() int { return int(s.running.Load()) }

// KeepaliveCount returns the number of keepalive@openssh.com requests seen.
func (s *Server) KeepaliveCount() int { return int(s.keepalives.Load()) }

// ForwardCount returns the number of direct-tcpip channels accepted.
func (s *Server) ForwardCount() int { return int(s.forwards.Load()) }

// ConnCount returns the total number of TCP connections accepted so far.
func (s *Server) ConnCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connCount
}

// ActiveConns returns the number of currently open TCP connections.
func (s *Server) ActiveConns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// DropConnections forcibly closes every live TCP connection; the listener
// keeps accepting new ones.
func (s *Server) DropConnections() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// PauseKeepalive makes the server stop answering keepalive@openssh.com
// requests (simulating a silently dead peer) while paused is true.
func (s *Server) PauseKeepalive(paused bool) { s.pauseKeepalive.Store(paused) }

// RefuseConnections makes the server close new TCP connections immediately
// while refuse is true.
func (s *Server) RefuseConnections(refuse bool) { s.refuse.Store(refuse) }

// Close stops the server, closes all connections, kills running commands and
// waits for every goroutine. It is safe to call more than once.
func (s *Server) Close() {
	s.once.Do(func() {
		s.cancel()
		_ = s.ln.Close()
		s.DropConnections()
	})
	s.wg.Wait()
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		nc, err := s.ln.Accept()
		if err != nil {
			return
		}
		if s.refuse.Load() {
			_ = nc.Close()
			continue
		}
		s.mu.Lock()
		s.connCount++
		s.conns[nc] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveConn(nc)
	}
}

func (s *Server) serveConn(nc net.Conn) {
	defer s.wg.Done()
	defer func() {
		_ = nc.Close()
		s.mu.Lock()
		delete(s.conns, nc)
		s.mu.Unlock()
	}()
	sc, chans, reqs, err := ssh.NewServerConn(nc, s.cfg)
	if err != nil {
		return
	}
	defer sc.Close()

	rf := &remoteForwards{s: s, sc: sc, ls: map[string]net.Listener{}}
	defer rf.closeAll()
	s.wg.Add(1)
	go s.handleGlobal(reqs, rf)

	var sessions atomic.Int32
	for nch := range chans {
		switch nch.ChannelType() {
		case "session":
			if n := int(sessions.Add(1)); s.set.maxSessions > 0 && n > s.set.maxSessions {
				sessions.Add(-1)
				_ = nch.Reject(ssh.ResourceShortage, "no more sessions")
				continue
			}
			s.wg.Add(1)
			go s.handleSession(nch, func() { sessions.Add(-1) })
		case "direct-tcpip":
			s.wg.Add(1)
			go s.handleForward(nch)
		default:
			_ = nch.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
}

func (s *Server) handleGlobal(reqs <-chan *ssh.Request, rf *remoteForwards) {
	defer s.wg.Done()
	for r := range reqs {
		if rf.handle(r) {
			continue
		}
		if r.Type == "keepalive@openssh.com" {
			s.keepalives.Add(1)
			if s.pauseKeepalive.Load() {
				continue // leave unanswered
			}
			_ = r.Reply(true, nil)
			continue
		}
		if r.WantReply {
			_ = r.Reply(false, nil)
		}
	}
}

func (s *Server) handleForward(nch ssh.NewChannel) {
	defer s.wg.Done()
	if !s.set.forward {
		_ = nch.Reject(ssh.Prohibited, "port forwarding disabled")
		return
	}
	var p struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(nch.ExtraData(), &p); err != nil {
		_ = nch.Reject(ssh.ConnectionFailed, "bad payload")
		return
	}
	var d net.Dialer
	target, err := d.DialContext(s.ctx, "tcp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
	if err != nil {
		_ = nch.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nch.Accept()
	if err != nil {
		_ = target.Close()
		return
	}
	s.forwards.Add(1)
	go ssh.DiscardRequests(reqs)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, ch); done <- struct{}{} }()
	go func() { _, _ = io.Copy(ch, target); done <- struct{}{} }()
	<-done
	_ = target.Close()
	_ = ch.Close()
	<-done
}

func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}
