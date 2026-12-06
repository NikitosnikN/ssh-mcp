package output

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const dirPrefix = "ssh-mcp-"

const (
	// ownerFile holds "pid nonce" of the process that created the session
	// directory; CleanStale uses it to tell live directories from leftovers.
	ownerFile = ".owner"
	// staleAge is how old a directory without an owner file must be to be
	// considered abandoned.
	staleAge = 24 * time.Hour
)

// Default limits used when NewStore gets zero values.
const (
	DefaultMaxSize   = 1 << 30
	DefaultInlineMax = 64 << 10
)

var reSID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// Store keeps command outputs on local disk, one directory per session:
//
//	<base>/ssh-mcp-<sid>/{meta.json,out/,jobs/}
//
// Output ids are global ("o1", "o2", ...). When the total size of all stored
// outputs exceeds the global limit the oldest outputs are evicted.
type Store struct {
	pid       int    // owner recorded in each session dir
	nonce     string // distinguishes this Store from other Stores of the process
	base      string
	maxSize   int64
	inlineMax int64

	usage  atomic.Int64
	nextID atomic.Int64

	mu       sync.Mutex
	sessions map[string]*SessionStore
	outputs  map[string]*Output
	order    []*Output // closed outputs, oldest first
	evicted  map[string]string
}

// NewStore creates a store below baseDir. maxSize is the global limit across
// all sessions (default 1 GiB), inlineMax the size up to which an output is
// kept purely in memory while it is being captured (default 64 KiB).
func NewStore(baseDir string, maxSize, inlineMax int64) (*Store, error) {
	if baseDir == "" {
		baseDir = os.TempDir()
	}
	if maxSize <= 0 {
		maxSize = DefaultMaxSize
	}
	if inlineMax <= 0 {
		inlineMax = DefaultInlineMax
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, fmt.Errorf("output store: %w", err)
	}
	return &Store{
		pid:       os.Getpid(),
		nonce:     newNonce(),
		base:      baseDir,
		maxSize:   maxSize,
		inlineMax: inlineMax,
		sessions:  map[string]*SessionStore{},
		outputs:   map[string]*Output{},
		evicted:   map[string]string{},
	}, nil
}

// CleanStale removes <base>/ssh-mcp-* directories that are not live and are
// stale: the owning process (see ownerFile) is gone, or, when the directory
// has no readable owner file, its mtime is older than staleAge. Directories
// of sessions in live or open in this store, and directories owned by any
// running process (including other ssh-mcp servers on the same base), are
// never touched. Intended for server start-up.
func (s *Store) CleanStale(live []string) error {
	keep := map[string]bool{}
	for _, sid := range live {
		keep[dirPrefix+sid] = true
	}
	s.mu.Lock()
	for sid := range s.sessions {
		keep[dirPrefix+sid] = true
	}
	s.mu.Unlock()
	ents, err := os.ReadDir(s.base)
	if err != nil {
		return err
	}
	var first error
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), dirPrefix) || keep[e.Name()] {
			continue
		}
		dir := filepath.Join(s.base, e.Name())
		if !s.dirStale(dir, e) {
			continue
		}
		if err := os.RemoveAll(dir); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// dirStale reports whether the session directory belongs to nobody alive.
func (s *Store) dirStale(dir string, e os.DirEntry) bool {
	if pid, _, ok := readOwner(dir); ok {
		return !pidAlive(pid)
	}
	info, err := e.Info()
	return err == nil && time.Since(info.ModTime()) > staleAge
}

// writeOwner records the owning process in <dir>/.owner as "pid nonce".
func (s *Store) writeOwner(dir string) error {
	return writeFileAtomic(filepath.Join(dir, ownerFile), []byte(fmt.Sprintf("%d %s\n", s.pid, s.nonce)))
}

func readOwner(dir string) (pid int, nonce string, ok bool) {
	b, err := os.ReadFile(filepath.Join(dir, ownerFile))
	if err != nil {
		return 0, "", false
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return 0, "", false
	}
	pid, err = strconv.Atoi(f[0])
	if err != nil || pid <= 0 {
		return 0, "", false
	}
	return pid, f[1], true
}

// pidAlive reports whether a process with that pid exists. EPERM means it
// exists under another user.
func pidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || !errors.Is(err, syscall.ESRCH)
}

func newNonce() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b[:])
}

// Session returns the store of session sid, creating its directory (0700)
// with out/ and jobs/ on first use. Outputs already present in an existing
// directory (persisted sessions) are loaded.
func (s *Store) Session(sid string) (*SessionStore, error) {
	if !reSID.MatchString(sid) {
		return nil, fmt.Errorf("output store: invalid session id %q", sid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ss, ok := s.sessions[sid]; ok {
		return ss, nil
	}
	dir := filepath.Join(s.base, dirPrefix+sid)
	for _, d := range []string{dir, filepath.Join(dir, "out"), filepath.Join(dir, "jobs")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("output store: %w", err)
		}
	}
	if err := s.writeOwner(dir); err != nil {
		return nil, fmt.Errorf("output store: %w", err)
	}
	ss := &SessionStore{store: s, sid: sid, dir: dir}
	s.sessions[sid] = ss
	s.loadExisting(ss)
	return ss, nil
}

// RemoveSession deletes the session directory and forgets its outputs.
func (s *Store) RemoveSession(sid string) error {
	if !reSID.MatchString(sid) {
		return fmt.Errorf("output store: invalid session id %q", sid)
	}
	s.mu.Lock()
	delete(s.sessions, sid)
	kept := s.order[:0]
	for _, o := range s.order {
		if o.Session == sid {
			s.forgetLocked(o, "its session was closed")
			continue
		}
		kept = append(kept, o)
	}
	s.order = kept
	s.mu.Unlock()
	return os.RemoveAll(filepath.Join(s.base, dirPrefix+sid))
}

// Get returns a finished output by its global id.
func (s *Store) Get(id string) (*Output, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.outputs[id]; ok {
		return o, nil
	}
	if why, ok := s.evicted[id]; ok {
		return nil, core.Errf(core.ErrNotFound, "output %s is gone: %s", id, why)
	}
	return nil, core.Errf(core.ErrNotFound, "output %s not found", id)
}

// Usage returns the number of bytes currently stored on disk.
func (s *Store) Usage() int64 { return s.usage.Load() }

// forgetLocked drops o from the index; s.mu must be held. The caller removes
// the files.
func (s *Store) forgetLocked(o *Output, why string) {
	delete(s.outputs, o.ID)
	s.evicted[o.ID] = why
	s.usage.Add(-o.disk)
	o.gone.Store(true)
}

// evictLocked removes the oldest outputs until usage fits the limit.
func (s *Store) evictLocked() {
	for s.usage.Load() > s.maxSize && len(s.order) > 0 {
		o := s.order[0]
		s.order = s.order[1:]
		s.forgetLocked(o, "evicted, storage limit reached")
		o.removeFiles()
	}
}

func (s *Store) newID() string {
	return "o" + strconv.FormatInt(s.nextID.Add(1), 10)
}

// loadExisting indexes outputs left in a persisted session directory.
func (s *Store) loadExisting(ss *SessionStore) {
	ents, _ := os.ReadDir(filepath.Join(ss.dir, "out"))
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(ss.dir, "out", name))
		if err != nil {
			continue
		}
		var m outJSON
		if json.Unmarshal(b, &m) != nil || m.ID == "" {
			continue
		}
		o := m.toOutput()
		o.store, o.ss = s, ss
		o.stdout = ss.loadStream(o.ID, ".out", o.StdoutBytes, o.StdoutLines)
		o.stderr = ss.loadStream(o.ID, ".err", o.StderrBytes, o.StderrLines)
		o.disk = int64(len(b)) + o.stdout.fileBytes + o.stderr.fileBytes
		if n, err := strconv.ParseInt(strings.TrimPrefix(o.ID, "o"), 10, 64); err == nil && n > s.nextID.Load() {
			s.nextID.Store(n)
		}
		s.outputs[o.ID] = o
		s.order = append(s.order, o)
		s.usage.Add(o.disk)
	}
}

// SessionStore is the output store of one session.
type SessionStore struct {
	store *Store
	sid   string
	dir   string
}

// Dir returns the session directory.
func (ss *SessionStore) Dir() string { return ss.dir }

// WriteMeta stores v as meta.json (0600) in the session directory.
func (ss *SessionStore) WriteMeta(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(ss.dir, "meta.json"), b)
}

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Meta describes the command an output belongs to.
type Meta struct {
	Session string    `json:"session"`
	Host    string    `json:"host"`
	Cmd     string    `json:"cmd"`
	Started time.Time `json:"started"`
}

// Writer captures the output of one command. Stdout() and Stderr() are safe
// for concurrent use.
type Writer struct {
	ss     *SessionStore
	id     string
	meta   Meta
	stdout *capture
	stderr *capture

	mu     sync.Mutex
	closed *Output
	err    error
}

// NewOutput allocates a global output id and returns a writer pair for it.
// Stdout and stderr are stored separately: out/oN.out and out/oN.err.
func (ss *SessionStore) NewOutput(m Meta) *Writer {
	s := ss.store
	id := s.newID()
	if m.Session == "" {
		m.Session = ss.sid
	}
	if m.Started.IsZero() {
		m.Started = time.Now()
	}
	add := func(n int64) { s.usage.Add(n) }
	base := filepath.Join(ss.dir, "out", id)
	return &Writer{
		ss:     ss,
		id:     id,
		meta:   m,
		stdout: newCapture(base+".out", s.inlineMax, s.maxSize, add),
		stderr: newCapture(base+".err", s.inlineMax, s.maxSize, add),
	}
}

// ID returns the output id allocated for this writer.
func (w *Writer) ID() string { return w.id }

// Stdout returns the stdout sink. Writes after Close fail.
func (w *Writer) Stdout() io.Writer { return w.stdout }

// Stderr returns the stderr sink. Writes after Close fail.
func (w *Writer) Stderr() io.Writer { return w.stderr }

// Close finishes the capture, persists metadata, registers the output in the
// store and evicts old outputs when the global limit is exceeded. Calling
// Close twice returns the first result.
func (w *Writer) Close(exit int, dur time.Duration) (*Output, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed != nil {
		return w.closed, w.err
	}
	s := w.ss.store
	sdOut, err1 := w.stdout.finish()
	sdErr, err2 := w.stderr.finish()
	o := &Output{
		ID: w.id, Meta: w.meta, Exit: exit, Duration: dur,
		StdoutBytes: sdOut.size, StderrBytes: sdErr.size,
		StdoutLines: sdOut.lines, StderrLines: sdErr.lines,
		store: s, ss: w.ss, stdout: sdOut, stderr: sdErr,
	}
	mb, merr := json.Marshal(newOutJSON(o))
	if merr == nil {
		merr = os.WriteFile(filepath.Join(w.ss.dir, "out", w.id+".json"), mb, 0o600)
	}
	o.disk = sdOut.fileBytes + sdErr.fileBytes + int64(len(mb))
	s.usage.Add(int64(len(mb)))

	s.mu.Lock()
	if _, ok := s.sessions[w.ss.sid]; ok {
		s.outputs[o.ID] = o
		s.order = append(s.order, o)
		s.evictLocked()
	} else {
		// The session was removed while the command was running.
		s.usage.Add(-o.disk)
		o.gone.Store(true)
		s.evicted[o.ID] = "its session was closed"
	}
	s.mu.Unlock()

	w.closed = o
	for _, e := range []error{err1, err2, merr} {
		if e != nil {
			w.err = fmt.Errorf("output %s: %w", w.id, e)
			break
		}
	}
	return o, w.err
}
