package output

import (
	"strings"
	"testing"
	"time"
)

func TestRender(t *testing.T) {
	hdr := Header{Host: "prod", Session: "s1", Cwd: "/root"}
	tests := []struct {
		name string
		h    Header
		rs   []CmdResult
		o    RenderOpts
		want string
	}{
		{"spec example", hdr, []CmdResult{
			{N: 1, Cmd: "df -h /", Status: "ok", Duration: 40 * time.Millisecond, Stdout: "/dev/md2 1.8T 12G 1.7T 1% /"},
			{N: 2, Cmd: "false", Status: "exit", Exit: 1, Duration: 10 * time.Millisecond},
			{N: 3, Cmd: "sleep 99", Status: "timeout", Duration: 30 * time.Second, OutID: "o7", Stderr: "..."},
		}, RenderOpts{}, "" +
			"prod s1 cwd=/root\n" +
			"[1 df -h /] ok\n" +
			"/dev/md2 1.8T 12G 1.7T 1% /\n" +
			"[2 false] exit=1\n" +
			"[3 sleep 99] timeout 30s [out:o7]\n" +
			"stderr:\n..."},
		{"full header", Header{Host: "prod", Session: "s1", Cwd: "/srv", Guard: "readonly ast+bwrap", Reconnected: true, TokEstimate: 840},
			[]CmdResult{{N: 1, Cmd: "uptime", Status: "ok", Stdout: "up 41d"}}, RenderOpts{},
			"prod s1 cwd=/srv [guard: readonly ast+bwrap] [reconnected] [~tok 840]\n[1 uptime] ok\nup 41d"},
		{"timing over 1s", hdr, []CmdResult{
			{N: 1, Cmd: "apt update", Status: "ok", Duration: 1500 * time.Millisecond},
			{N: 2, Cmd: "x", Status: "ok", Duration: time.Second},
			{N: 3, Cmd: "build", Status: "exit", Exit: 2, Duration: 95 * time.Second, OutID: "o3"},
		}, RenderOpts{}, "prod s1 cwd=/root\n[1 apt update] ok 1.5s\n[2 x] ok\n[3 build] exit=2 1m35s [out:o3]"},
		{"show timing", hdr, []CmdResult{
			{N: 1, Cmd: "df", Status: "ok", Duration: 40 * time.Millisecond},
			{N: 2, Cmd: "f", Status: "exit", Exit: 1, Duration: 10 * time.Millisecond},
		}, RenderOpts{ShowTiming: true}, "prod s1 cwd=/root\n[1 df] ok 0.04s\n[2 f] exit=1 0.01s"},
		{"id replaces cmd", hdr, []CmdResult{
			{N: 1, ID: "disk", Cmd: "df -h /", Status: "ok", Stdout: "1%"},
		}, RenderOpts{}, "prod s1 cwd=/root\n[disk] ok\n1%"},
		{"long cmd cut", hdr, []CmdResult{
			{N: 1, Cmd: strings.Repeat("a", 100), Status: "ok"},
			{N: 2, Cmd: "echo 1\necho   2", Status: "ok"},
		}, RenderOpts{}, "prod s1 cwd=/root\n[1 " + strings.Repeat("a", 59) + "…] ok\n[2 echo 1 echo 2] ok"},
		{"stderr with stdout", hdr, []CmdResult{
			{N: 1, Cmd: "make", Status: "exit", Exit: 2, Stdout: "building", Stderr: "boom"},
		}, RenderOpts{}, "prod s1 cwd=/root\n[1 make] exit=2\nbuilding\nstderr:\nboom"},
		{"stderr only", hdr, []CmdResult{
			{N: 1, Cmd: "cat x", Status: "exit", Exit: 1, Stderr: "cat: x: No such file"},
		}, RenderOpts{}, "prod s1 cwd=/root\n[1 cat x] exit=1\nstderr:\ncat: x: No such file"},
		{"denied", hdr, []CmdResult{
			{N: 1, Cmd: "rm -rf /", Status: "denied", Note: "rm -rf is not allowed in readonly"},
		}, RenderOpts{}, "prod s1 cwd=/root\n[1 rm -rf /] denied: rm -rf is not allowed in readonly"},
		{"skipped and cancelled", hdr, []CmdResult{
			{N: 2, Cmd: "b", Status: "skipped", Note: "after failure of 1"},
			{N: 3, Cmd: "c", Status: "cancelled"},
		}, RenderOpts{}, "prod s1 cwd=/root\n[2 b] skipped: after failure of 1\n[3 c] cancelled"},
		{"job", hdr, []CmdResult{
			{N: 1, Cmd: "make all", Status: "job", Note: "job j3 started"},
		}, RenderOpts{}, "prod s1 cwd=/root\n[1 make all] job j3 started"},
		{"expect failed", hdr, []CmdResult{
			{N: 1, Cmd: "systemctl is-active x", Status: "ok", Note: "expect failed: stdout does not contain \"active\"", Stdout: "inactive", OutID: "o4"},
		}, RenderOpts{}, "prod s1 cwd=/root\n[1 systemctl is-active x] ok expect failed: stdout does not contain \"active\" [out:o4]\ninactive"},
		{"quiet all ok", hdr, []CmdResult{
			{N: 1, Cmd: "a", Status: "ok", Stdout: "x"}, {N: 2, Cmd: "b", Status: "ok"},
		}, RenderOpts{Quiet: true}, "prod s1 cwd=/root\n2/2 ok"},
		{"quiet with failures", hdr, []CmdResult{
			{N: 1, Cmd: "a", Status: "ok", Stdout: "x"},
			{N: 2, Cmd: "b", Status: "exit", Exit: 1, Stdout: "bad"},
			{N: 3, Cmd: "c", Status: "ok", Note: "expect failed: jq is not true", Stdout: "{}"},
		}, RenderOpts{Quiet: true}, "prod s1 cwd=/root\n[2 b] exit=1\nbad\n[3 c] ok expect failed: jq is not true\n{}\n1/3 ok"},
		{"no header fields", Header{}, []CmdResult{{N: 1, Cmd: "a", Status: "ok"}}, RenderOpts{}, "[1 a] ok"},
		{"empty", hdr, nil, RenderOpts{Quiet: true}, "prod s1 cwd=/root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Render(tt.h, tt.rs, tt.o); got != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

func TestFormatDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		40 * time.Millisecond: "0.04s", 1500 * time.Millisecond: "1.5s", 30 * time.Second: "30s",
		90 * time.Second: "1m30s", time.Hour + 5*time.Minute: "1h5m0s",
	} {
		if got := FormatDuration(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}
