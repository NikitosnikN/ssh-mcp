package output

import (
	"bytes"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func newTestStore(t *testing.T, maxSize, inlineMax int64) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := NewStore(dir, maxSize, inlineMax)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func mustSession(t *testing.T, s *Store, sid string) *SessionStore {
	t.Helper()
	ss, err := s.Session(sid)
	if err != nil {
		t.Fatal(err)
	}
	return ss
}

func writeOut(t *testing.T, ss *SessionStore, cmd, out, errOut string, exit int) *Output {
	t.Helper()
	w := ss.NewOutput(Meta{Host: "h", Cmd: cmd})
	w.Stdout().Write([]byte(out))
	w.Stderr().Write([]byte(errOut))
	o, err := w.Close(exit, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestStoreSessionLayoutAndPerms(t *testing.T) {
	s, base := newTestStore(t, 0, 0)
	ss := mustSession(t, s, "s1")
	if ss.Dir() != filepath.Join(base, "ssh-mcp-s1") {
		t.Errorf("dir %s", ss.Dir())
	}
	for _, d := range []string{ss.Dir(), filepath.Join(ss.Dir(), "out"), filepath.Join(ss.Dir(), "jobs")} {
		st, err := os.Stat(d)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", d, err, st)
		}
	}
	if again := mustSession(t, s, "s1"); again != ss {
		t.Error("Session is not idempotent")
	}
	if err := ss.WriteMeta(map[string]string{"host": "prod"}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(ss.Dir(), "meta.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("meta.json: %v %v", err, st)
	}
	o := writeOut(t, ss, "echo hi", "hi\n", "warn\n", 0)
	for _, ext := range []string{".out", ".err", ".json"} {
		st, err := os.Stat(filepath.Join(ss.Dir(), "out", o.ID+ext))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", ext, err, st)
		}
	}
	for _, bad := range []string{"", "../x", "a/b", ".."} {
		if _, err := s.Session(bad); err == nil {
			t.Errorf("Session(%q) accepted", bad)
		}
	}
}

func TestStoreInlineAndStreamed(t *testing.T) {
	s, _ := newTestStore(t, 0, 1024)
	ss := mustSession(t, s, "s1")

	small := writeOut(t, ss, "small", "hello\nworld\n", "", 0)
	if small.stdout.spilled || small.StdoutLines != 2 || small.StdoutBytes != 12 {
		t.Errorf("small: %+v", small.stdout)
	}
	if b, err := small.Stdout(); err != nil || string(b) != "hello\nworld\n" {
		t.Errorf("read: %q %v", b, err)
	}
	if b, _ := small.Stderr(); len(b) != 0 {
		t.Errorf("stderr: %q", b)
	}

	var big bytes.Buffer
	for i := 1; i <= 5000; i++ {
		fmt.Fprintf(&big, "line number %d\n", i)
	}
	w := ss.NewOutput(Meta{Cmd: "journalctl"})
	// Write in odd-sized chunks to exercise the spill boundary.
	data := big.Bytes()
	for len(data) > 0 {
		n := min(len(data), 777)
		w.Stdout().Write(data[:n])
		data = data[n:]
	}
	o, err := w.Close(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !o.stdout.spilled || o.StdoutLines != 5000 || o.StdoutBytes != int64(big.Len()) {
		t.Fatalf("big: spilled=%v lines=%d bytes=%d", o.stdout.spilled, o.StdoutLines, o.StdoutBytes)
	}
	if o.stdout.mem != nil || len(o.stdout.head) > 1024 || len(o.stdout.tail) > 1024 {
		t.Errorf("memory not bounded: mem=%d head=%d tail=%d", len(o.stdout.mem), len(o.stdout.head), len(o.stdout.tail))
	}
	got, err := o.Stdout()
	if err != nil || !bytes.Equal(got, big.Bytes()) {
		t.Errorf("file content differs (%v)", err)
	}
	head, _ := o.Head(StreamStdout, 2)
	if len(head) != 2 || head[0] != "line number 1" {
		t.Errorf("head %v", head)
	}
	tail, _ := o.Tail(StreamStdout, 3)
	if len(tail) != 3 || tail[2] != "line number 5000" || tail[0] != "line number 4998" {
		t.Errorf("tail %v", tail)
	}
	// Shaping uses the windows, not the whole file.
	sh, err := o.ShapeStream(StreamStdout, ShapeOpts{MaxLines: 20, MaxBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if !sh.Truncated || !strings.HasPrefix(sh.Text, "line number 1\n") || !strings.HasSuffix(sh.Text, "line number 5000") {
		t.Errorf("shaped: %q", sh.Text)
	}
	if !strings.Contains(sh.Text, "lines omitted [out:"+o.ID+"]") {
		t.Errorf("no marker: %q", sh.Text)
	}
	if sh.Lines != 5000 {
		t.Errorf("Lines=%d, want 5000", sh.Lines)
	}
	if len(strings.Split(sh.Text, "\n")) > 20 {
		t.Errorf("too many lines")
	}
}

func TestStoreStderrSeparate(t *testing.T) {
	s, _ := newTestStore(t, 0, 0)
	ss := mustSession(t, s, "s1")
	o := writeOut(t, ss, "x", "out\n", "err1\nerr2", 3)
	if o.Exit != 3 || o.StderrLines != 2 || o.StderrBytes != 9 || o.StdoutLines != 1 {
		t.Errorf("%+v", o)
	}
	e, _ := o.Stderr()
	if string(e) != "err1\nerr2" {
		t.Errorf("%q", e)
	}
	if o.Session != "s1" || o.Host != "h" || o.Started.IsZero() {
		t.Errorf("meta %+v", o.Meta)
	}
}

func TestStoreConcurrentWrites(t *testing.T) {
	s, _ := newTestStore(t, 0, 512)
	ss := mustSession(t, s, "s1")
	var wg sync.WaitGroup
	// Two streams of one output written concurrently, plus many outputs.
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := ss.NewOutput(Meta{Cmd: "c"})
			var inner sync.WaitGroup
			for _, wr := range []func([]byte) (int, error){w.Stdout().Write, w.Stderr().Write} {
				inner.Add(1)
				go func() {
					defer inner.Done()
					for j := 0; j < 200; j++ {
						wr([]byte("0123456789\n"))
					}
				}()
			}
			inner.Wait()
			o, err := w.Close(0, 0)
			if err != nil || o.StdoutLines != 200 || o.StderrLines != 200 {
				t.Errorf("close: %v %+v", err, o)
			}
		}()
	}
	wg.Wait()
	ids := map[string]bool{}
	for i := 1; i <= 8; i++ {
		id := fmt.Sprintf("o%d", i)
		o, err := s.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		ids[o.ID] = true
		if b, _ := o.Stdout(); len(b) != 2200 {
			t.Errorf("%s: %d bytes", id, len(b))
		}
	}
	if len(ids) != 8 {
		t.Errorf("ids not unique: %v", ids)
	}
}

func TestStoreWriteAfterClose(t *testing.T) {
	s, _ := newTestStore(t, 0, 0)
	ss := mustSession(t, s, "s1")
	w := ss.NewOutput(Meta{})
	w.Stdout().Write([]byte("a"))
	o1, _ := w.Close(0, 0)
	if _, err := w.Stdout().Write([]byte("b")); err == nil {
		t.Error("write after close succeeded")
	}
	o2, _ := w.Close(1, 0)
	if o1 != o2 {
		t.Error("second Close must return the first result")
	}
}

func TestStoreGlobalIDsAcrossSessions(t *testing.T) {
	s, _ := newTestStore(t, 0, 0)
	a, b := mustSession(t, s, "s1"), mustSession(t, s, "s2")
	o1 := writeOut(t, a, "a", "1", "", 0)
	o2 := writeOut(t, b, "b", "2", "", 0)
	o3 := writeOut(t, a, "c", "3", "", 0)
	if o1.ID != "o1" || o2.ID != "o2" || o3.ID != "o3" {
		t.Errorf("ids %s %s %s", o1.ID, o2.ID, o3.ID)
	}
	if got, err := s.Get("o2"); err != nil || got.Session != "s2" {
		t.Errorf("Get: %v %v", got, err)
	}
	_, err := s.Get("o99")
	if ce, ok := err.(*core.Error); !ok || ce.Code != core.ErrNotFound {
		t.Errorf("want not_found, got %v", err)
	}
}

func TestStoreEviction(t *testing.T) {
	// limit fits roughly two 1000-byte outputs (plus metadata)
	s, _ := newTestStore(t, 2600, 4096)
	ss := mustSession(t, s, "s1")
	payload := strings.Repeat("x", 999) + "\n"
	var ids []string
	for i := 0; i < 5; i++ {
		ids = append(ids, writeOut(t, ss, "c", payload, "", 0).ID)
		if u := s.Usage(); u > 2600 {
			t.Fatalf("usage %d exceeds limit after output %d", u, i)
		}
	}
	// oldest are gone, newest is kept
	_, err := s.Get(ids[0])
	if err == nil || !strings.Contains(err.Error(), "evicted") {
		t.Errorf("oldest: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ss.Dir(), "out", ids[0]+".out")); !os.IsNotExist(err) {
		t.Errorf("evicted file still on disk: %v", err)
	}
	last, err := s.Get(ids[4])
	if err != nil {
		t.Fatalf("newest evicted: %v", err)
	}
	if _, err := last.Stdout(); err != nil {
		t.Error(err)
	}
}

func TestStoreEvictionAcrossSessionsAndHeldHandle(t *testing.T) {
	s, _ := newTestStore(t, 2600, 4096)
	a, b := mustSession(t, s, "s1"), mustSession(t, s, "s2")
	payload := strings.Repeat("y", 1000)
	first := writeOut(t, a, "old", payload, "", 0)
	writeOut(t, b, "mid", payload, "", 0)
	writeOut(t, b, "new", payload, "", 0)
	if _, err := s.Get(first.ID); err == nil {
		t.Fatal("oldest output of another session was not evicted")
	}
	// A handle obtained before eviction reports the eviction instead of data.
	if _, err := first.Stdout(); err == nil || !strings.Contains(err.Error(), "gone") {
		t.Errorf("held handle: %v", err)
	}
}

func TestStoreHugeOutputRespectsLimit(t *testing.T) {
	s, _ := newTestStore(t, 10_000, 1024)
	ss := mustSession(t, s, "s1")
	w := ss.NewOutput(Meta{Cmd: "yes"})
	chunk := []byte(strings.Repeat("abcdefghi\n", 100))
	for i := 0; i < 100; i++ { // 100 KB
		w.Stdout().Write(chunk)
	}
	o, err := w.Close(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if o.StdoutBytes != 100_000 || o.StdoutLines != 10_000 {
		t.Errorf("accounting: %d bytes %d lines", o.StdoutBytes, o.StdoutLines)
	}
	if s.Usage() > 10_000 {
		t.Errorf("usage %d over limit", s.Usage())
	}
}

// deadPID returns the pid of a process that has exited.
func deadPID(t *testing.T) int {
	t.Helper()
	c := osexec.Command("true")
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	return c.Process.Pid
}

func mkOwned(t *testing.T, base, name string, pid int) string {
	t.Helper()
	dir := filepath.Join(base, name)
	if err := os.MkdirAll(filepath.Join(dir, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ownerFile), []byte(fmt.Sprintf("%d abc\n", pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func remaining(t *testing.T, base string) string {
	t.Helper()
	ents, _ := os.ReadDir(base)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return strings.Join(names, ",")
}

func TestStoreCleanStale(t *testing.T) {
	s, base := newTestStore(t, 0, 0)
	mustSession(t, s, "s1") // open in this store
	mustSession(t, s, "s2")
	os.MkdirAll(filepath.Join(base, "unrelated"), 0o700)
	mkOwned(t, base, "ssh-mcp-dead", deadPID(t))
	mkOwned(t, base, "ssh-mcp-alive", os.Getppid()) // another running process
	// no owner file: kept while fresh, removed when older than 24h
	os.MkdirAll(filepath.Join(base, "ssh-mcp-fresh"), 0o700)
	old := filepath.Join(base, "ssh-mcp-old")
	os.MkdirAll(old, 0o700)
	past := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	if err := s.CleanStale(nil); err != nil {
		t.Fatal(err)
	}
	want := "ssh-mcp-alive,ssh-mcp-fresh,ssh-mcp-s1,ssh-mcp-s2,unrelated"
	if got := remaining(t, base); got != want {
		t.Errorf("remaining: %s, want %s", got, want)
	}
}

func TestStoreCleanStaleKeepsLiveList(t *testing.T) {
	_, base := newTestStore(t, 0, 0)
	mkOwned(t, base, "ssh-mcp-dead", deadPID(t))
	mkOwned(t, base, "ssh-mcp-sx", deadPID(t))
	s2, _ := NewStore(base, 0, 0)
	if err := s2.CleanStale([]string{"sx"}); err != nil {
		t.Fatal(err)
	}
	if got := remaining(t, base); got != "ssh-mcp-sx" {
		t.Errorf("remaining: %s", got)
	}
}

func TestStoresInSameBaseDoNotDeleteEachOther(t *testing.T) {
	base := t.TempDir()
	a, _ := NewStore(base, 0, 0)
	b, _ := NewStore(base, 0, 0)
	ssA := mustSession(t, a, "sa1111")
	o := writeOut(t, ssA, "c", "data", "", 0)
	mustSession(t, b, "sb2222")
	if err := b.CleanStale(nil); err != nil {
		t.Fatal(err)
	}
	if err := a.CleanStale(nil); err != nil {
		t.Fatal(err)
	}
	if got := remaining(t, base); got != "ssh-mcp-sa1111,ssh-mcp-sb2222" {
		t.Errorf("remaining: %s", got)
	}
	if got, err := a.Get(o.ID); err != nil {
		t.Errorf("output of a lost: %v %v", got, err)
	} else if b, _ := got.Stdout(); string(b) != "data" {
		t.Errorf("data: %q", b)
	}
	// Once the owner is gone the directory is fair game.
	if err := os.WriteFile(filepath.Join(base, "ssh-mcp-sa1111", ownerFile),
		[]byte(fmt.Sprintf("%d x\n", deadPID(t))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.CleanStale(nil); err != nil {
		t.Fatal(err)
	}
	if got := remaining(t, base); got != "ssh-mcp-sb2222" {
		t.Errorf("remaining: %s", got)
	}
}

func TestSessionDirOwnerFile(t *testing.T) {
	s, base := newTestStore(t, 0, 0)
	mustSession(t, s, "s1")
	pid, nonce, ok := readOwner(filepath.Join(base, "ssh-mcp-s1"))
	if !ok || pid != os.Getpid() || nonce != s.nonce || nonce == "" {
		t.Errorf("owner: %d %q %v", pid, nonce, ok)
	}
	if _, _, ok := readOwner(base); ok {
		t.Error("missing owner file must not parse")
	}
}

func TestStoreRemoveSession(t *testing.T) {
	s, base := newTestStore(t, 0, 0)
	ss := mustSession(t, s, "s1")
	o := writeOut(t, ss, "c", "data", "", 0)
	keep := writeOut(t, mustSession(t, s, "s2"), "c", "other", "", 0)
	before := s.Usage()
	if err := s.RemoveSession("s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(base, "ssh-mcp-s1")); !os.IsNotExist(err) {
		t.Errorf("dir remains: %v", err)
	}
	if _, err := s.Get(o.ID); err == nil || !strings.Contains(err.Error(), "session was closed") {
		t.Errorf("Get after RemoveSession: %v", err)
	}
	if _, err := o.Stdout(); err == nil {
		t.Error("held handle still readable")
	}
	if _, err := s.Get(keep.ID); err != nil {
		t.Errorf("other session affected: %v", err)
	}
	if s.Usage() >= before {
		t.Errorf("usage not reduced: %d -> %d", before, s.Usage())
	}
	// Removing twice / unknown is fine; the session can be recreated.
	if err := s.RemoveSession("s1"); err != nil {
		t.Error(err)
	}
	mustSession(t, s, "s1")
}

func TestStoreCloseAfterRemoveSession(t *testing.T) {
	s, base := newTestStore(t, 0, 0)
	ss := mustSession(t, s, "s1")
	w := ss.NewOutput(Meta{Cmd: "slow"})
	w.Stdout().Write([]byte("partial"))
	s.RemoveSession("s1")
	o, _ := w.Close(0, 0)
	if _, err := s.Get(o.ID); err == nil {
		t.Error("output of a removed session registered")
	}
	if s.Usage() != 0 {
		t.Errorf("usage %d", s.Usage())
	}
	_ = base
}

func TestStoreReloadExistingSession(t *testing.T) {
	dir := t.TempDir()
	s1, _ := NewStore(dir, 0, 0)
	ss := mustSession(t, s1, "s1")
	o := writeOut(t, ss, "uptime", "up 3 days\n", "", 0)

	// a "restarted server" over the same directory (persist_sessions)
	s2, _ := NewStore(dir, 0, 0)
	ss2 := mustSession(t, s2, "s1")
	got, err := s2.Get(o.ID)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := got.Stdout(); string(b) != "up 3 days\n" || got.Cmd != "uptime" {
		t.Errorf("reloaded: %q %+v", b, got.Meta)
	}
	n := writeOut(t, ss2, "next", "x", "", 0)
	if n.ID == o.ID {
		t.Errorf("id reused: %s", n.ID)
	}
	if s2.Usage() == 0 {
		t.Error("usage not recounted")
	}
}
