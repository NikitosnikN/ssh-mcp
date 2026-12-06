package exec

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

// Job states.
const (
	JobRunning = "running"
	JobDone    = "done"
	JobKilled  = "killed"
	JobLost    = "lost" // channel job whose connection dropped, or a remote job that vanished
)

const (
	maxJobBuf   = 8 << 20 // in-memory buffer of a channel job
	maxReadSize = 1 << 20 // bytes fetched per remote read
)

// Job is a background command.
type Job struct {
	ID      string
	Session string
	Host    string
	Cmd     string
	Started time.Time
	Channel bool // readonly mode: bound to its SSH channel, nothing on the host

	sess *session.Session

	mu     sync.Mutex
	state  string
	exit   int
	outOff int64
	errOff int64
	killed bool
	// channel jobs
	out, err *jobBuf
	cancel   context.CancelFunc
	done     chan struct{}
}

// JobInfo is a snapshot for listings.
type JobInfo struct {
	ID, Session, Host, Cmd string
	Status                 string
	Exit                   int
	Started                time.Time
	Channel                bool
}

// ReadResult is what Read and Wait return: output produced since the
// previous read.
type ReadResult struct {
	ID     string
	Status string // running | done | killed | lost
	Exit   int
	Stdout string // shaped
	Stderr string
	OutID  string // set when the chunk was truncated
	NewOut int    // bytes of stdout/stderr consumed by this read
	Text   string // compact rendering
}

// Finished reports whether the job has ended.
func (r *ReadResult) Finished() bool { return r.Status != JobRunning }

// Jobs manages background jobs of all sessions.
type Jobs struct {
	Pool *sshpool.Pool
	// RemoteBase is the host directory below which session dirs are made
	// ("/tmp" by default).
	RemoteBase string
	// Poll is the polling interval of Wait (200ms by default).
	Poll time.Duration

	defaults config.Defaults
	mu       sync.Mutex
	next     int
	jobs     map[string]*Job
	rtReady  map[string]bool // session id -> remote dir created
	swept    map[string]bool // session id -> stale host dirs already swept
}

// NewJobs creates a job manager.
func NewJobs(pool *sshpool.Pool, d config.Defaults) *Jobs {
	return &Jobs{
		Pool: pool, RemoteBase: "/tmp", Poll: 200 * time.Millisecond,
		defaults: d, jobs: map[string]*Job{}, rtReady: map[string]bool{},
	}
}

func (m *Jobs) rt(sid string) string {
	base := m.RemoteBase
	if base == "" {
		base = "/tmp"
	}
	return strings.TrimRight(base, "/") + "/ssh-mcp-" + sid
}

func (m *Jobs) newJob(sess *session.Session, cmd string) *Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	j := &Job{
		ID: "j" + strconv.Itoa(m.next), Session: sess.ID, Host: sess.Host,
		Cmd: cmd, Started: time.Now(), sess: sess, state: JobRunning, exit: -1,
	}
	m.jobs[j.ID] = j
	return j
}

func (m *Jobs) drop(id string) {
	m.mu.Lock()
	delete(m.jobs, id)
	m.mu.Unlock()
}

// Get returns a job by id.
func (m *Jobs) Get(id string) (*Job, error) {
	m.mu.Lock()
	j, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return nil, core.Errf(core.ErrNotFound, "job %s not found", id)
	}
	return j, nil
}

// List returns the jobs of session sid (all sessions when empty), refreshing
// the state of running remote jobs best-effort.
func (m *Jobs) List(ctx context.Context, sid string) []JobInfo {
	m.mu.Lock()
	var js []*Job
	for _, j := range m.jobs {
		if sid == "" || j.Session == sid {
			js = append(js, j)
		}
	}
	m.mu.Unlock()
	sort.Slice(js, func(a, b int) bool { return jobNum(js[a].ID) < jobNum(js[b].ID) })
	out := make([]JobInfo, len(js))
	for i, j := range js {
		if !j.Channel {
			_ = m.refresh(ctx, j)
		}
		j.mu.Lock()
		out[i] = JobInfo{
			ID: j.ID, Session: j.Session, Host: j.Host, Cmd: j.Cmd, Status: j.state,
			Exit: j.exit, Started: j.Started, Channel: j.Channel,
		}
		j.mu.Unlock()
	}
	return out
}

func jobNum(id string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(id, "j"))
	return n
}

// Start launches script as a job of sess. In readonly mode the job is bound
// to its SSH channel; otherwise it is detached on the host.
func (m *Jobs) Start(ctx context.Context, sess *session.Session, cmd, script string) (*Job, error) {
	j := m.newJob(sess, cmd)
	var err error
	if sess.Mode() == core.ModeReadonly {
		m.startChannel(j, script)
	} else {
		err = m.startRemote(ctx, j, script)
	}
	if err != nil {
		m.drop(j.ID)
		return nil, err
	}
	return j, nil
}

// jobBuf is an append-only buffer with a size cap.
type jobBuf struct {
	mu      sync.Mutex
	b       []byte
	dropped int64
}

func (b *jobBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := maxJobBuf - len(b.b); room >= len(p) {
		b.b = append(b.b, p...)
	} else {
		if room > 0 {
			b.b = append(b.b, p[:room]...)
		}
		b.dropped += int64(len(p) - max(room, 0))
	}
	return len(p), nil
}

// from returns bytes after offset off.
func (b *jobBuf) from(off int64) []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if off >= int64(len(b.b)) {
		return nil
	}
	return append([]byte(nil), b.b[off:]...)
}

func (m *Jobs) startChannel(j *Job, script string) {
	j.Channel = true
	j.out, j.err = &jobBuf{}, &jobBuf{}
	j.done = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	j.cancel = cancel
	w := j.sess.Store().NewOutput(output.Meta{
		Session: j.Session, Host: j.Host, Cmd: j.Cmd, Started: j.Started,
	})
	go func() {
		defer close(j.done)
		defer cancel()
		res, err := m.Pool.Exec(ctx, j.sess.Target, sshpool.ExecRequest{
			Cmd:    script,
			Stdout: multiWriter(j.out, w.Stdout()),
			Stderr: multiWriter(j.err, w.Stderr()),
		})
		j.mu.Lock()
		switch {
		case j.killed:
			j.state = JobKilled
		case err != nil:
			j.state = JobLost
		default:
			j.state, j.exit = JobDone, res.Exit
		}
		exit := j.exit
		j.mu.Unlock()
		_, _ = w.Close(exit, time.Since(j.Started))
	}()
}

type tee struct {
	a, b interface{ Write([]byte) (int, error) }
}

func (t tee) Write(p []byte) (int, error) {
	_, _ = t.b.Write(p) // the stored copy is best effort
	return t.a.Write(p)
}

func multiWriter(a, b interface{ Write([]byte) (int, error) }) tee { return tee{a, b} }

func (m *Jobs) chunk(j *Job) (out, errb []byte) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.Channel {
		out, errb = j.out.from(j.outOff), j.err.from(j.errOff)
	}
	return
}

// Read returns the output produced since the previous read.
func (m *Jobs) Read(ctx context.Context, id string) (*ReadResult, error) {
	j, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	j.sess.Touch()
	var out, errb []byte
	if j.Channel {
		out, errb = m.chunk(j)
	} else {
		if out, errb, err = m.readRemote(ctx, j); err != nil {
			return nil, err
		}
	}
	j.mu.Lock()
	j.outOff += int64(len(out))
	j.errOff += int64(len(errb))
	st, exit := j.state, j.exit
	j.mu.Unlock()
	return m.result(j, st, exit, out, errb), nil
}

func (m *Jobs) result(j *Job, st string, exit int, out, errb []byte) *ReadResult {
	r := &ReadResult{ID: j.ID, Status: st, Exit: exit, NewOut: len(out) + len(errb)}
	if r.NewOut > 0 {
		w := j.sess.Store().NewOutput(output.Meta{
			Session: j.Session, Host: j.Host, Cmd: "job " + j.ID, Started: time.Now(),
		})
		_, _ = w.Stdout().Write(out)
		_, _ = w.Stderr().Write(errb)
		o, err := w.Close(max(exit, 0), 0)
		if err == nil {
			so := output.ShapeOpts{
				MaxLines: m.defaults.Output.MaxLines, MaxBytes: int(m.defaults.Output.MaxBytes),
				Redact: true, CollapseTables: true, Dedupe: true,
			}
			so1, _ := o.ShapeStream(output.StreamStdout, so)
			se1, _ := o.ShapeStream(output.StreamStderr, so)
			r.Stdout, r.Stderr = so1.Text, se1.Text
			if so1.Truncated || se1.Truncated {
				r.OutID = o.ID
			}
		}
	}
	r.Text = r.render()
	return r
}

func (r *ReadResult) render() string {
	var sb strings.Builder
	sb.WriteString(r.ID + " " + r.Status)
	if r.Status == JobDone {
		fmt.Fprintf(&sb, " exit=%d", r.Exit)
	}
	if r.OutID != "" {
		sb.WriteString(" [out:" + r.OutID + "]")
	}
	if r.NewOut == 0 {
		sb.WriteString(" (no new output)")
	} else {
		if r.Stdout != "" {
			sb.WriteString("\n" + r.Stdout)
		}
		if r.Stderr != "" {
			sb.WriteString("\nstderr:\n" + r.Stderr)
		}
	}
	return sb.String()
}

// Wait polls until the job ends or timeout elapses, then returns the new
// output like Read.
func (m *Jobs) Wait(ctx context.Context, id string, timeout time.Duration) (*ReadResult, error) {
	j, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = m.defaults.CommandTimeout.D()
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	poll := m.Poll
	if poll <= 0 {
		poll = 200 * time.Millisecond
	}
	for {
		if j.Channel {
			select {
			case <-j.done:
			case <-deadline.C:
			case <-ctx.Done():
			}
			break
		}
		if err := m.refresh(ctx, j); err != nil {
			return nil, err
		}
		if j.finished() {
			break
		}
		select {
		case <-time.After(poll):
			continue
		case <-deadline.C:
		case <-ctx.Done():
		}
		break
	}
	return m.Read(ctx, id)
}

func (j *Job) finished() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.state != JobRunning
}
