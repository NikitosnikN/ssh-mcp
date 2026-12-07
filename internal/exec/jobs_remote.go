package exec

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// ktFunc kills a process tree (children first); $1 is the signal name.
const ktFunc = `kt() { for c in $(pgrep -P "$2" 2>/dev/null); do kt "$1" "$c"; done; kill -"$1" "$2" 2>/dev/null; }`

func (m *Jobs) paths(j *Job) (rt, base string) {
	rt = m.rt(j.Session)
	return rt, rt + "/jobs/" + j.ID
}

func (m *Jobs) execOut(ctx context.Context, sess *session.Session, cmd string) (stdout, stderr []byte, res sshpool.ExecResult, err error) {
	var so, se bytes.Buffer
	res, err = m.Pool.Exec(ctx, sess.Target, sshpool.ExecRequest{Cmd: cmd, Stdout: &so, Stderr: &se})
	return so.Bytes(), se.Bytes(), res, err
}

// startRemote launches j detached on the host: setsid nohup bash -c '...'
// with output files below $RT/jobs and the exit status captured in jN.rc.
func (m *Jobs) startRemote(ctx context.Context, j *Job, script string) error {
	rt, base := m.paths(j)
	// The job writes its own pid once it runs detached; the launcher waits
	// for that so closing the channel can never catch it half-started.
	pid := session.Quote(base + ".pid")
	inner := "echo $$ > " + pid + "\n(\n" + script + "\n)\necho $? > " + session.Quote(base+".rc.tmp") +
		"\nmv " + session.Quote(base+".rc.tmp") + " " + session.Quote(base+".rc")
	var sb strings.Builder
	sb.WriteString("RT=" + session.Quote(rt) + "\n")
	sb.WriteString(`mkdir -m 700 -p "$RT" && mkdir -m 700 -p "$RT/jobs" || exit 1` + "\n")
	sweep := m.takeSweep(j.Session)
	if sweep {
		sb.WriteString(sweepScript(rt))
	}
	// Without setsid (e.g. macOS hosts) job control gives the job its own
	// process group so it survives the channel being closed.
	sb.WriteString("if command -v setsid >/dev/null 2>&1; then S=setsid; else S=; set -m; fi\n")
	fmt.Fprintf(&sb, "$S nohup bash -c %s </dev/null >%s 2>%s &\n",
		session.Quote(inner), session.Quote(base+".out"), session.Quote(base+".err"))
	sb.WriteString("i=0; while [ ! -s " + pid + " ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done\n")
	sb.WriteString("[ -s " + pid + " ] || echo $! > " + pid + "\n")
	_, se, res, err := m.execOut(ctx, j.sess, sb.String())
	if err != nil {
		m.undoSweep(j.Session, sweep)
		return fmt.Errorf("start job: %w", err)
	}
	if res.Exit != 0 {
		m.undoSweep(j.Session, sweep)
		return core.Errf(core.ErrInternal, "start job: exit %d: %s", res.Exit, strings.TrimSpace(string(se)))
	}
	m.mu.Lock()
	m.rtReady[j.Session] = true
	m.mu.Unlock()
	return nil
}

// takeSweep reports whether the caller must sweep stale host directories:
// true once per session.
func (m *Jobs) takeSweep(sid string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.swept == nil {
		m.swept = map[string]bool{}
	}
	if m.swept[sid] {
		return false
	}
	m.swept[sid] = true
	return true
}

func (m *Jobs) undoSweep(sid string, taken bool) {
	if !taken {
		return
	}
	m.mu.Lock()
	delete(m.swept, sid)
	m.mu.Unlock()
}

// sweepScript removes ssh-mcp-* directories of the same user next to rt that
// have seen no activity for 24 hours (leftovers of dead servers). A directory
// counts as active when anything inside it changed, since a long job only
// touches its own files, not the directory. Best effort and silent.
func sweepScript(rt string) string {
	dir := rt[:strings.LastIndexByte(rt, '/')]
	if dir == "" {
		dir = "/"
	}
	return "( find " + session.Quote(dir) + ` -maxdepth 1 -name 'ssh-mcp-*' -type d -user "$(id -un)" -mmin +1440 2>/dev/null | ` +
		`while IFS= read -r d; do [ "$d" = "$RT" ] && continue; ` +
		`[ -z "$(find "$d" -mmin -1440 -print -quit 2>/dev/null)" ] && rm -rf "$d"; done ) >/dev/null 2>&1 || true` + "\n"
}

// refresh updates the state of a remote job from its rc/pid files.
func (m *Jobs) refresh(ctx context.Context, j *Job) error {
	if j.Channel || j.finished() {
		return nil
	}
	_, base := m.paths(j)
	q := session.Quote
	// rc is checked again after the liveness probe: the job may finish in
	// between, and a finished job must never be reported as gone.
	cmd := fmt.Sprintf(`if [ -f %[1]s ]; then echo "rc $(cat %[1]s)"; `+
		`elif kill -0 "$(cat %[2]s 2>/dev/null)" 2>/dev/null; then echo run; `+
		`elif [ -f %[1]s ]; then echo "rc $(cat %[1]s)"; else echo gone; fi`,
		q(base+".rc"), q(base+".pid"))
	so, _, res, err := m.execOut(ctx, j.sess, cmd)
	if err != nil {
		return err
	}
	if res.Exit != 0 {
		return core.Errf(core.ErrInternal, "job status: exit %d", res.Exit)
	}
	f := strings.Fields(string(so))
	j.mu.Lock()
	defer j.mu.Unlock()
	switch {
	case len(f) == 2 && f[0] == "rc":
		n, _ := strconv.Atoi(f[1])
		j.exit = n
		j.state = JobDone
		if j.killed {
			j.state = JobKilled
		}
	case len(f) == 1 && f[0] == "gone":
		j.state = JobLost
		if j.killed {
			j.state = JobKilled
		}
	}
	return nil
}

// readRemote fetches the stdout/stderr bytes after the saved offsets. The
// state is refreshed first so a job seen as finished has all its output.
func (m *Jobs) readRemote(ctx context.Context, j *Job) (out, errb []byte, err error) {
	if err = m.refresh(ctx, j); err != nil {
		return nil, nil, err
	}
	_, base := m.paths(j)
	j.mu.Lock()
	oo, eo := j.outOff, j.errOff
	j.mu.Unlock()
	cmd := fmt.Sprintf("tail -c +%d %s 2>/dev/null | head -c %d; tail -c +%d %s 2>/dev/null | head -c %d >&2; true",
		oo+1, session.Quote(base+".out"), maxReadSize,
		eo+1, session.Quote(base+".err"), maxReadSize)
	out, errb, _, err = m.execOut(ctx, j.sess, cmd)
	return out, errb, err
}

// Kill terminates a job (SIGTERM, then SIGKILL after a short grace).
func (m *Jobs) Kill(ctx context.Context, id string) error {
	j, err := m.Get(id)
	if err != nil {
		return err
	}
	if j.finished() {
		return nil
	}
	j.mu.Lock()
	j.killed = true
	j.mu.Unlock()
	if j.Channel {
		j.cancel()
		select {
		case <-j.done:
		case <-time.After(5 * time.Second):
		case <-ctx.Done():
		}
		return nil
	}
	_, base := m.paths(j)
	pid := session.Quote(base + ".pid")
	cmd := ktFunc + "\nP=$(cat " + pid + " 2>/dev/null); [ -n \"$P\" ] || exit 0\n" +
		"kt TERM $P; kill -TERM -- -$P 2>/dev/null\nsleep 0.5\n" +
		"if kill -0 $P 2>/dev/null; then kt KILL $P; kill -KILL -- -$P 2>/dev/null; fi\nexit 0"
	if _, _, _, err := m.execOut(ctx, j.sess, cmd); err != nil {
		return err
	}
	// Give the wrapper a moment to write rc, then settle the state.
	for i := 0; i < 20; i++ {
		if err := m.refresh(ctx, j); err != nil || j.finished() {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	j.mu.Lock()
	j.state = JobKilled
	j.mu.Unlock()
	return nil
}

// CloseSession cancels the jobs of a closing session and removes its host
// directory. It is meant to be registered with Manager.OnClose.
func (m *Jobs) CloseSession(sess *session.Session) {
	m.mu.Lock()
	var mine []*Job
	for id, j := range m.jobs {
		if j.Session == sess.ID {
			mine = append(mine, j)
			delete(m.jobs, id)
		}
	}
	remote := m.rtReady[sess.ID]
	delete(m.rtReady, sess.ID)
	m.mu.Unlock()
	for _, j := range mine {
		if j.Channel && j.cancel != nil {
			j.cancel()
			select {
			case <-j.done:
			case <-time.After(3 * time.Second):
			}
		}
	}
	if !remote {
		return
	}
	rt := session.Quote(m.rt(sess.ID))
	cmd := ktFunc + "\nfor f in " + rt + "/jobs/*.pid; do [ -f \"$f\" ] || continue; P=$(cat \"$f\"); " +
		"kt TERM $P; kill -TERM -- -$P 2>/dev/null; done\nrm -rf " + rt + "\nexit 0"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _, _, _ = m.execOut(ctx, sess, cmd)
}
