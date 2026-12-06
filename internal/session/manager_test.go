package session

import (
	"errors"
	"os"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/output"
	"github.com/NikitosnikN/ssh-mcp/internal/sshpool"
)

func errCode(err error) string {
	var ce *core.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newMgr(t *testing.T, hosts map[string]config.Host) (*Manager, *fakeClock, *output.Store) {
	t.Helper()
	cfg := config.Default()
	cfg.Hosts = hosts
	cfg.Defaults.IdleTTL = config.Duration(10 * time.Minute)
	st, err := output.NewStore(t.TempDir(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := New(cfg, nil, st, func(alias string) (*sshpool.Target, error) {
		return &sshpool.Target{Alias: alias}, nil
	})
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	m.SetClock(clk.Now)
	t.Cleanup(func() { _ = m.Shutdown() })
	return m, clk, st
}

func TestOpenGetListDefault(t *testing.T) {
	m, _, _ := newMgr(t, map[string]config.Host{"a": {}, "b": {Mode: "readonly"}})
	s1, err := m.Open("a", Opts{Cwd: "/srv", Env: map[string]string{"X": "1"}})
	if err != nil || !reSessionID.MatchString(s1.ID) || s1.Cwd() != "/srv" || s1.Env()["X"] != "1" || s1.Mode() != core.ModeStandard {
		t.Fatalf("open: %+v %v", s1, err)
	}
	d1, err := m.Default("a")
	if err != nil || !d1.Default || d1.ID == s1.ID || !reSessionID.MatchString(d1.ID) {
		t.Fatalf("default: %+v %v", d1, err)
	}
	if d2, _ := m.Default("a"); d2 != d1 {
		t.Error("Default must be stable")
	}
	b, _ := m.Default("b")
	if b.Mode() != core.ModeReadonly {
		t.Errorf("host mode ignored: %s", b.Mode())
	}
	if got, _ := m.Get(s1.ID); got != s1 {
		t.Error("Get")
	}
	if l := m.List(); len(l) != 3 || l[0].ID != s1.ID || l[1].ID != d1.ID || l[2].ID != b.ID {
		t.Errorf("list: %+v", l)
	}
	if _, err := m.Open("nope", Opts{}); err == nil {
		t.Error("unknown host must fail")
	}
	if _, err := m.Get("s99"); err == nil {
		t.Error("unknown session must fail")
	}
	if _, err := m.Open("a", Opts{Env: map[string]string{"A B": "x"}}); err == nil {
		t.Error("bad env key must fail")
	}
}

var reSessionID = regexp.MustCompile(`^s[a-z2-7]{6}$`)

func TestSessionIDsAreRandomAndUnique(t *testing.T) {
	m, _, _ := newMgr(t, map[string]config.Host{"a": {}})
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		s, err := m.Open("a", Opts{})
		if err != nil {
			t.Fatal(err)
		}
		if !reSessionID.MatchString(s.ID) || seen[s.ID] {
			t.Fatalf("bad or duplicate id %q", s.ID)
		}
		seen[s.ID] = true
	}
	if l := m.List(); len(l) != 200 {
		t.Errorf("list: %d", len(l))
	}
}

func TestMaxMode(t *testing.T) {
	m, _, _ := newMgr(t, map[string]config.Host{
		"ro":   {MaxMode: "readonly"},
		"std":  {},
		"full": {Mode: "full"},
		"cap":  {Mode: "full", MaxMode: "standard"},
	})
	if _, err := m.Open("ro", Opts{Mode: "standard"}); err == nil {
		t.Error("ro host must refuse standard")
	}
	s, err := m.Default("ro")
	if err != nil || s.Mode() != core.ModeReadonly {
		t.Fatalf("ro default must clamp to readonly: %v %v", s, err)
	}
	if _, err := m.Set(s.ID, Opts{Mode: "standard"}); errCode(err) != core.ErrForbidden {
		t.Errorf("escalation: %v", err)
	}
	std, _ := m.Default("std")
	if _, err := m.Set(std.ID, Opts{Mode: "full"}); err == nil {
		t.Error("full must be refused unless config allows")
	}
	if _, err := m.Set(std.ID, Opts{Mode: "readonly"}); err != nil {
		t.Error(err)
	}
	if _, err := m.Set(std.ID, Opts{Mode: "standard"}); err != nil {
		t.Error("de-escalation back to standard is allowed:", err)
	}
	if _, err := m.Set(std.ID, Opts{Mode: "bogus"}); err == nil {
		t.Error("bogus mode")
	}
	f, _ := m.Open("full", Opts{Mode: "full"})
	if f.Mode() != core.ModeFull {
		t.Error("full host may open full")
	}
	c, _ := m.Default("cap")
	if c.Mode() != core.ModeStandard {
		t.Errorf("cap clamps default mode, got %s", c.Mode())
	}
}

func TestSetCwdEnv(t *testing.T) {
	m, _, _ := newMgr(t, map[string]config.Host{"a": {}})
	s, _ := m.Open("a", Opts{Env: map[string]string{"A": "1", "B": "2"}})
	if _, err := m.Set(s.ID, Opts{Cwd: "/x", Env: map[string]string{"A": "", "C": "3"}}); err != nil {
		t.Fatal(err)
	}
	env := s.Env()
	if s.Cwd() != "/x" || len(env) != 2 || env["B"] != "2" || env["C"] != "3" {
		t.Errorf("cwd=%s env=%v", s.Cwd(), env)
	}
	if _, err := m.Set(s.ID, Opts{Env: map[string]string{"bad key": "1"}}); err == nil {
		t.Error("bad key")
	}
	s.SetPrev("ls", "out")
	if v, ok := s.Prev("ls"); !ok || v != "out" {
		t.Error("prev")
	}
}

func TestReapAndClose(t *testing.T) {
	m, clk, st := newMgr(t, map[string]config.Host{"a": {}})
	idle, _ := m.Open("a", Opts{})
	busy, _ := m.Open("a", Opts{})
	active, _ := m.Open("a", Opts{})
	dir := idle.Store().Dir()
	var closed []string
	m.OnClose(func(s *Session) { closed = append(closed, s.ID) })

	busy.Begin()
	clk.Add(9 * time.Minute)
	active.Touch()
	if got := m.Reap(); len(got) != 0 {
		t.Fatalf("nothing is stale yet: %v", got)
	}
	clk.Add(2 * time.Minute) // idle & busy are 11m old, active 2m
	got := m.Reap()
	if len(got) != 1 || got[0] != idle.ID {
		t.Fatalf("reaped %v, want only %s (busy session must survive)", got, idle.ID)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("store dir must be removed: %v", err)
	}
	if len(closed) != 1 || closed[0] != idle.ID {
		t.Errorf("hooks: %v", closed)
	}
	busy.End()
	clk.Add(11 * time.Minute)
	if got := m.Reap(); len(got) != 2 {
		t.Errorf("after End both are stale: %v", got)
	}
	if err := m.Close(idle.ID); err == nil {
		t.Error("double close must fail")
	}
	_ = st
}

func TestReaperGoroutineAndShutdown(t *testing.T) {
	m, clk, _ := newMgr(t, map[string]config.Host{"a": {}})
	s, _ := m.Open("a", Opts{})
	m.StartReaper(5 * time.Millisecond)
	clk.Add(time.Hour)
	deadline := time.Now().Add(3 * time.Second)
	for len(m.List()) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("reaper did not close the idle session")
		}
		time.Sleep(5 * time.Millisecond)
	}
	s2, _ := m.Open("a", Opts{})
	if err := m.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s2.Store().Dir()); !os.IsNotExist(err) {
		t.Error("shutdown must remove dirs")
	}
	_ = s
}

func TestDefaultReopenedAfterClose(t *testing.T) {
	m, _, _ := newMgr(t, map[string]config.Host{"a": {}})
	d, _ := m.Default("a")
	if err := m.Close(d.ID); err != nil {
		t.Fatal(err)
	}
	d2, err := m.Default("a")
	if err != nil || d2.ID == d.ID {
		t.Errorf("default must be recreated: %v %v", d2, err)
	}
}
