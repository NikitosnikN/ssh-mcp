package sshtest

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

var signalNumbers = map[string]syscall.Signal{
	"ABRT": syscall.SIGABRT, "ALRM": syscall.SIGALRM, "HUP": syscall.SIGHUP,
	"INT": syscall.SIGINT, "KILL": syscall.SIGKILL, "QUIT": syscall.SIGQUIT,
	"TERM": syscall.SIGTERM, "USR1": syscall.SIGUSR1, "USR2": syscall.SIGUSR2,
}

func signalName(sig syscall.Signal) string {
	for n, s := range signalNumbers {
		if s == sig {
			return n
		}
	}
	return "TERM"
}

func isTerminating(name string) bool {
	switch name {
	case "TERM", "KILL", "INT", "HUP", "QUIT":
		return true
	}
	return false
}

func (s *Server) handleSession(nch ssh.NewChannel, release func()) {
	defer s.wg.Done()
	var relOnce sync.Once
	rel := func() { relOnce.Do(release) }
	defer rel()

	sleepCtx(s.ctx, s.set.latency)
	ch, reqs, err := nch.Accept()
	if err != nil {
		return
	}

	// closedCtx is cancelled when the client closes the channel or the
	// connection/server goes away.
	closedCtx, closedCancel := context.WithCancel(s.ctx)
	defer closedCancel()

	var (
		env      []string
		handlers sync.WaitGroup
		started  bool
		current  *runningExec
	)
	defer func() {
		closedCancel()
		handlers.Wait()
		_ = ch.Close()
	}()

	for req := range reqs {
		switch req.Type {
		case "env":
			var kv struct{ Name, Value string }
			if ssh.Unmarshal(req.Payload, &kv) == nil {
				env = append(env, kv.Name+"="+kv.Value)
				_ = req.Reply(true, nil)
			} else {
				_ = req.Reply(false, nil)
			}
		case "exec":
			var p struct{ Command string }
			if started || ssh.Unmarshal(req.Payload, &p) != nil {
				_ = req.Reply(false, nil)
				continue
			}
			started = true
			_ = req.Reply(true, nil)

			sigCh := make(chan string, 8)
			ctx, cancel := context.WithCancel(closedCtx)
			var exitSig string
			e := Exec{
				Command: p.Command, Stdin: ch, Stdout: ch, Stderr: ch.Stderr(),
				Context: ctx, Signals: sigCh, Env: env, closed: closedCtx, exitSignal: &exitSig,
			}
			s.mu.Lock()
			s.commands = append(s.commands, p.Command)
			s.mu.Unlock()
			s.running.Add(1)
			handlers.Add(1)
			// Signal requests are handled in this loop, so keep the hooks.
			current = &runningExec{sigCh: sigCh, cancel: cancel}
			go func() {
				defer handlers.Done()
				defer cancel()
				sleepCtx(closedCtx, s.set.latency)
				code := s.runHandler(e)
				s.running.Add(-1)
				rel() // free the slot before the client sees the close
				if exitSig != "" {
					_ = ch.CloseWrite() // flush EOF before exit-signal
					_, _ = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
						Signal     string
						CoreDumped bool
						Error      string
						Lang       string
					}{exitSig, false, "", ""}))
				} else {
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(code)}))
				}
				_ = ch.Close()
			}()
		case "signal":
			var p struct{ Name string }
			if ssh.Unmarshal(req.Payload, &p) == nil && current != nil && !s.set.ignoreSig {
				select {
				case current.sigCh <- p.Name:
				default:
				}
				if isTerminating(p.Name) {
					current.cancel()
				}
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "subsystem":
			var p struct{ Name string }
			if started || !s.set.sftp || ssh.Unmarshal(req.Payload, &p) != nil || p.Name != "sftp" {
				_ = req.Reply(false, nil)
				continue
			}
			started = true
			_ = req.Reply(true, nil)
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(s.root))
				if err == nil {
					_ = srv.Serve()
					_ = srv.Close()
				}
				rel()
				_ = ch.Close()
			}()
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// runningExec lets the request loop reach the exec started on its channel.
type runningExec struct {
	sigCh  chan string
	cancel context.CancelFunc
}

func (s *Server) runHandler(e Exec) int {
	if s.set.handler != nil {
		return s.set.handler(e)
	}
	return s.runBash(e)
}

// runBash executes the command with bash in the server's root directory and
// reports the real exit status. Signals are forwarded to the process group; if
// the channel closes the group is killed.
func (s *Server) runBash(e Exec) int {
	cmd := exec.Command("bash", "-c", e.Command)
	cmd.Dir = s.root
	cmd.Env = append(os.Environ(), "HOME="+s.root)
	cmd.Env = append(cmd.Env, e.Env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = e.Stdout
	cmd.Stderr = e.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_, _ = io.WriteString(e.Stderr, "sshtest: "+err.Error()+"\n")
		return 255
	}
	// Do not let a blocked stdin read keep Wait waiting.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		_, _ = io.WriteString(e.Stderr, "sshtest: "+err.Error()+"\n")
		return 127
	}
	go func() {
		_, _ = io.Copy(stdin, e.Stdin)
		_ = stdin.Close()
	}()

	pgid := cmd.Process.Pid
	if s.set.ignoreSig {
		return s.abandonOnClose(cmd, e)
	}
	done := make(chan struct{})
	var fwd sync.WaitGroup
	fwd.Add(1)
	go func() {
		defer fwd.Done()
		for {
			select {
			case name := <-e.Signals:
				if sig, ok := signalNumbers[name]; ok {
					_ = syscall.Kill(-pgid, sig)
				}
			case <-e.closed.Done():
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
				return
			case <-done:
				return
			}
		}
	}()

	err = cmd.Wait()
	close(done)
	fwd.Wait()
	// Reap stragglers that outlived the shell.
	_ = syscall.Kill(-pgid, syscall.SIGKILL)

	return exitCode(e, err)
}

// abandonOnClose waits for the command like runBash does, but when the
// channel closes it returns immediately and leaves the process running.
func (s *Server) abandonOnClose(cmd *exec.Cmd, e Exec) int {
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	select {
	case err := <-waited:
		return exitCode(e, err)
	case <-e.closed.Done():
		return -1
	}
}

func exitCode(e Exec, err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			e.SetExitSignal(signalName(ws.Signal()))
			return -1
		}
		return ee.ExitCode()
	}
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return 255
	}
	return 0
}
