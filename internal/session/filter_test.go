package session

import (
	"bytes"
	"testing"
)

func feed(t *testing.T, chunks ...string) (string, string, bool) {
	t.Helper()
	var sink bytes.Buffer
	f := NewTrailerFilter(&sink)
	for _, c := range chunks {
		n, err := f.Write([]byte(c))
		if err != nil || n != len(c) {
			t.Fatalf("Write(%q) = %d, %v", c, n, err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	cwd, ok := f.Cwd()
	return sink.String(), cwd, ok
}

func TestTrailerFilter(t *testing.T) {
	const tr = "\x1eSSHMCP /var/log\x1e"
	tests := []struct {
		name   string
		chunks []string
		out    string
		cwd    string
		seen   bool
	}{
		{"trailer only", []string{tr}, "", "/var/log", true},
		{"after text", []string{"warn: x\n" + tr}, "warn: x\n", "/var/log", true},
		{"no trailer", []string{"just stderr\n"}, "just stderr\n", "", false},
		{"split in prefix", []string{"e\n\x1eSSH", "MCP /var/log\x1e"}, "e\n", "/var/log", true},
		{"split after esc", []string{"e\n\x1e", "SSHMCP /var/log\x1e"}, "e\n", "/var/log", true},
		{"split in path", []string{"\x1eSSHMCP /var", "/log", "\x1e"}, "", "/var/log", true},
		{"split before final", []string{"\x1eSSHMCP /var/log", "\x1e"}, "", "/var/log", true},
		{"byte by byte", bytewise("a" + tr + "b"), "ab", "/var/log", true},
		{"stray esc", []string{"a\x1eb"}, "a\x1eb", "", false},
		{"lone esc at end is dropped", []string{"a\x1e"}, "a", "", false},
		{"truncated trailer dropped", []string{"a\x1eSSHMCP /va"}, "a", "", false},
		{"empty pwd", []string{"\x1eSSHMCP \x1e"}, "", "", true},
		{"two trailers last wins", []string{tr + "\x1eSSHMCP /tmp\x1e"}, "", "/tmp", true},
		{"text on both sides", []string{"a", tr, "b"}, "ab", "/var/log", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, cwd, seen := feed(t, tt.chunks...)
			if out != tt.out || cwd != tt.cwd || seen != tt.seen {
				t.Errorf("out=%q cwd=%q seen=%v; want %q %q %v", out, cwd, seen, tt.out, tt.cwd, tt.seen)
			}
		})
	}
}

func bytewise(s string) []string {
	out := make([]string, len(s))
	for i := range s {
		out[i] = s[i : i+1]
	}
	return out
}

// Every split point of a message must give the same result.
func TestTrailerFilterAllSplits(t *testing.T) {
	msg := "oops\n\x1eSSHMCP /a b/c\x1e"
	for i := 0; i <= len(msg); i++ {
		out, cwd, seen := feed(t, msg[:i], msg[i:])
		if out != "oops\n" || cwd != "/a b/c" || !seen {
			t.Errorf("split %d: out=%q cwd=%q seen=%v", i, out, cwd, seen)
		}
	}
}

func TestTrailerFilterPid(t *testing.T) {
	const pm = "\x1eSSHMCP-PID 4242\x1e"
	const tr = "\x1eSSHMCP /var/log\x1e"
	msg := pm + "warn\n" + tr
	for i := 0; i <= len(msg); i++ {
		var sink bytes.Buffer
		f := NewTrailerFilter(&sink)
		_, _ = f.Write([]byte(msg[:i]))
		_, _ = f.Write([]byte(msg[i:]))
		_ = f.Close()
		pid, ok := f.Pid()
		cwd, seen := f.Cwd()
		if sink.String() != "warn\n" || pid != 4242 || !ok || cwd != "/var/log" || !seen {
			t.Fatalf("split %d: out=%q pid=%d/%v cwd=%q/%v", i, sink.String(), pid, ok, cwd, seen)
		}
	}
	for name, in := range map[string]string{
		"non-numeric": "\x1eSSHMCP-PID abc\x1e",
		"pid 1":       "\x1eSSHMCP-PID 1\x1e",
	} {
		var sink bytes.Buffer
		f := NewTrailerFilter(&sink)
		_, _ = f.Write([]byte(in))
		if _, ok := f.Pid(); ok || sink.Len() != 0 {
			t.Errorf("%s: pid accepted or leaked %q", name, sink.String())
		}
	}
	var sink bytes.Buffer
	f := NewTrailerFilter(&sink)
	_, _ = f.Write([]byte("a\x1eSSHMCP-P"))
	_ = f.Close()
	if sink.String() != "a" {
		t.Errorf("truncated pid marker leaked: %q", sink.String())
	}
}
