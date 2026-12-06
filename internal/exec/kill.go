package exec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// killTimeout bounds the second-channel kill; it is independent of the
// cancelled command context.
const killTimeout = 5 * time.Second

// killScript terminates the process tree rooted at pid: children first
// (kt), then the process group (the wrapper shell leads one when sshd made
// it a session leader), TERM first and KILL after a short grace.
func killScript(pid int) string {
	p := fmt.Sprint(pid)
	// G is the real process group of pid: under bwrap the announced shell is
	// not the group leader. Never signal our own group or a missing one.
	return ktFunc + "\n" +
		"P=" + p + "\n" +
		"G=$(ps -o pgid= -p $P 2>/dev/null | tr -d ' '); O=$(ps -o pgid= -p $$ 2>/dev/null | tr -d ' ')\n" +
		"[ \"$G\" = \"$O\" ] && G=\n" +
		"kt TERM $P; kill -TERM -- -$P 2>/dev/null; [ -n \"$G\" ] && kill -TERM -- -$G 2>/dev/null\n" +
		"alive() { kill -0 $P 2>/dev/null || kill -0 -- -$P 2>/dev/null || { [ -n \"$G\" ] && kill -0 -- -$G 2>/dev/null; }; }\n" +
		"i=0; while [ $i -lt 10 ] && alive; do sleep 0.05; i=$((i+1)); done\n" +
		"if alive; then kt KILL $P; kill -KILL -- -$P 2>/dev/null; [ -n \"$G\" ] && kill -KILL -- -$G 2>/dev/null; fi\nexit 0"
}

// killRemote kills the command whose wrapper announced pid through a fresh
// exec channel. OpenSSH ignores SSH "signal" requests for root, so the
// signals sshpool sends on cancellation are not enough. It reports whether a
// kill was attempted (false when the pid marker has not been seen).
func (r *Runner) killRemote(t *sshpool.Target, f *session.TrailerFilter) bool {
	pid, ok := f.Pid()
	if !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), killTimeout)
	defer cancel()
	_, _ = r.Pool.Exec(ctx, t, sshpool.ExecRequest{
		Cmd: killScript(pid), Stdout: io.Discard, Stderr: io.Discard,
	})
	return true
}

// guardKill runs killRemote as soon as ctx ends while the command is still
// running. The returned function must be called after Exec returned with its
// error: it makes sure a kill was attempted when the command was cut short
// by ctx (the pid marker may only have arrived after ctx ended) and waits for
// it to finish.
func (r *Runner) guardKill(ctx context.Context, t *sshpool.Target, f *session.TrailerFilter) func(err error) {
	execDone := make(chan struct{})
	finished := make(chan struct{})
	killed := false
	go func() {
		defer close(finished)
		select {
		case <-ctx.Done():
			killed = r.killRemote(t, f)
		case <-execDone:
		}
	}()
	return func(err error) {
		close(execDone)
		<-finished
		if !killed && err != nil && ctx.Err() != nil && !isLost(err) {
			r.killRemote(t, f)
		}
	}
}

func isLost(err error) bool { return errors.Is(err, sshpool.ErrConnectionLost) }
