package facts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSummarizeErrorsCollapsesAndFoldsNoise(t *testing.T) {
	raw := []string{
		"Dec  6 14:00:01 web1 sshd[11]: error: kex_exchange_identification: read: Connection reset by peer",
		"Dec  6 14:00:02 web1 sshd[12]: error: kex_exchange_identification: read: Connection reset by peer",
		"Dec  6 14:00:03 web1 sshd[13]: error: banner exchange: Connection from 1.2.3.4 port 5555: invalid format",
		"Dec  6 14:00:04 web1 sshd[14]: error: maximum authentication attempts exceeded for invalid user x from 5.6.7.8 port 22 ssh2 [preauth]",
		"Dec  6 14:00:05 web1 nginx[8]: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)",
		"Dec  6 14:00:06 web1 nginx[8]: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)",
		"Dec  6 14:00:07 web1 kernel: something failed",
	}
	got := summarizeErrors(raw)
	want := []string{
		"×2 nginx: bind() to <IP> failed (<NUM>: Address already in use)",
		"kernel: something failed",
		"sshd preauth noise ×4",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSummarizeErrorsLimitsTemplates(t *testing.T) {
	var raw []string
	for _, p := range []string{"alpha", "bravo", "charlie", "delta", "echo"} {
		raw = append(raw, "Dec  6 14:00:00 h "+p+"[1]: "+p+" exploded")
	}
	got := summarizeErrors(raw)
	if len(got) != maxErrTemplates+1 || got[len(got)-1] != "… 2 more errors" {
		t.Errorf("got %q", got)
	}
}

func TestSummarizeErrorsEdgeCases(t *testing.T) {
	if got := summarizeErrors(nil); got != nil {
		t.Errorf("nil input: %q", got)
	}
	// `-o cat` lines without any prefix still work.
	got := summarizeErrors([]string{"kernel: something failed"})
	if len(got) != 1 || !strings.Contains(got[0], "something failed") {
		t.Errorf("got %q", got)
	}
	// Only noise: one counter line, nothing else.
	got = summarizeErrors([]string{"Dec  6 14:00:01 h sshd[1]: error: kex_exchange_identification: read: Connection reset by peer"})
	if len(got) != 1 || got[0] != "sshd preauth noise ×1" {
		t.Errorf("got %q", got)
	}
	// A non-sshd program with similar words is not noise.
	got = summarizeErrors([]string{"Dec  6 14:00:01 h haproxy[1]: Connection reset by peer [preauth]"})
	if len(got) != 1 || strings.Contains(got[0], "noise") {
		t.Errorf("got %q", got)
	}
	long := "Dec  6 14:00:01 h app[1]: " + strings.Repeat("x", 400)
	if got = summarizeErrors([]string{long}); len([]rune(got[0])) > 160 {
		t.Errorf("line not truncated: %d", len([]rune(got[0])))
	}
}

func TestNoisyHostGolden(t *testing.T) {
	f := Parse(loadFixture(t, "noisy"))
	got := f.Render() + "\n"
	p := filepath.Join("testdata", "noisy.golden")
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("missing golden (run with -update): %v", err)
	}
	if got != string(want) {
		t.Errorf("render mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
	}
	errs := 0
	for _, l := range strings.Split(got, "\n") {
		if strings.HasPrefix(l, "err: ") {
			errs++
		}
	}
	if errs > maxErrTemplates+2 {
		t.Errorf("%d err lines, want at most %d", errs, maxErrTemplates+2)
	}
}
