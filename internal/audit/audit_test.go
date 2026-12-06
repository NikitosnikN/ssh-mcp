package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestLogWritesJSONL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	exit := 0
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Log(Record{Action: "run", Host: "prod", Cmd: "df -h", Exit: &exit})
		}()
	}
	wg.Wait()
	l.Close()

	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("perm = %v", st.Mode().Perm())
	}
	f, _ := os.Open(p)
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("line %d: %v", n, err)
		}
		if r.Time.IsZero() || r.Cmd != "df -h" {
			t.Fatalf("bad record %+v", r)
		}
		n++
	}
	if n != 20 {
		t.Fatalf("got %d lines", n)
	}
}

func TestNilLogger(t *testing.T) {
	l, err := Open("")
	if err != nil || l != nil {
		t.Fatal("empty path should disable audit")
	}
	l.Log(Record{Action: "run"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}
