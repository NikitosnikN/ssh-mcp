package engine

import (
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/logpat"
)

func mustPlanLogs(t *testing.T, req core.LogsRequest) *logPlan {
	t.Helper()
	p, err := planLogs(req)
	if err != nil {
		t.Fatalf("planLogs: %v", err)
	}
	return p
}

func TestPlanLogsDefaultsAndSince(t *testing.T) {
	tests := []struct {
		since, kind, want string
	}{
		{"", "unit", ""}, {"10m", "unit", "10m"}, {"2H", "unit", "2h"}, {"1d", "journal", "24h"}, {"-1h", "unit", "1h"},
		{"2w", "journal", "336h"}, {"90s", "docker", "90s"}, {"boot", "journal", "boot"},
		{"2026-12-06", "journal", "2026-12-06"}, {"2026-12-06T14:00:00Z", "docker", "2026-12-06T14:00:00Z"},
		{"30 min", "unit", "30m"},
	}
	for _, tt := range tests {
		got, err := normSince(tt.since, tt.kind)
		if err != nil || got != tt.want {
			t.Errorf("normSince(%q,%s) = %q,%v want %q", tt.since, tt.kind, got, err, tt.want)
		}
	}
	p := mustPlanLogs(t, core.LogsRequest{Unit: "nginx"})
	if p.lines != core.LogsDefaultLines || p.kind != srcUnit || p.label() != "unit nginx" {
		t.Errorf("plan: %+v", p)
	}
}

func TestBuildJournalCmd(t *testing.T) {
	tests := []struct {
		name string
		req  core.LogsRequest
		cur  *logCursor
		want []string
		not  []string
	}{
		{"unit tail", core.LogsRequest{Unit: "nginx"}, nil,
			[]string{"journalctl --no-pager -o json --show-cursor -u 'nginx' -n 2000"}, []string{"--since", "tail", "grep"}},
		{"whole journal level", core.LogsRequest{Journal: true, Level: "warn", Lines: 50}, nil,
			[]string{"-p warning", "-n 50"}, []string{"-u"}},
		{"since is cut with tail", core.LogsRequest{Unit: "ssh", Since: "10m", Lines: 100}, nil,
			[]string{"--since '-600s'", "| tail -n 101"}, []string{"-n 100 "}},
		{"since absolute", core.LogsRequest{Journal: true, Since: "2026-12-06T14:00:00Z"}, nil,
			[]string{"--since '2026-12-06 14:00:00'"}, nil},
		{"boot", core.LogsRequest{Unit: "ssh", Since: "boot"}, nil, []string{" -b"}, []string{"--since"}},
		{"cursor wins over since", core.LogsRequest{Unit: "ssh", Since: "1h", SinceLast: true}, &logCursor{journal: "s=1;i=2"},
			[]string{"--after-cursor 's=1;i=2'", "-n 2000"}, []string{"--since", "tail"}},
		{"grep keeps cursor line", core.LogsRequest{Unit: "ssh", Grep: "Failed|Invalid"}, nil,
			[]string{"grep -E -a -e 'Failed|Invalid' -e '^-- cursor:'"}, nil},
		{"quoting", core.LogsRequest{Unit: "a'b; rm -rf /"}, nil, []string{`-u 'a'\''b; rm -rf /'`}, nil},
	}
	for _, tt := range tests {
		got := buildJournalCmd(mustPlanLogs(t, tt.req), tt.cur)
		for _, w := range tt.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q lacks %q", tt.name, got, w)
			}
		}
		for _, n := range tt.not {
			if strings.Contains(got, n) {
				t.Errorf("%s: %q must not contain %q", tt.name, got, n)
			}
		}
	}
}

func TestBuildDockerCmd(t *testing.T) {
	got := buildDockerCmd(mustPlanLogs(t, core.LogsRequest{Docker: "web-1", Lines: 500, Since: "1h"}), nil)
	if got != "docker logs --timestamps --tail 500 --since '1h' -- 'web-1' 2>&1" {
		t.Errorf("got %q", got)
	}
	got = buildDockerCmd(mustPlanLogs(t, core.LogsRequest{Docker: "web", Since: "1h", Grep: "ERR"}), &logCursor{stamp: "2026-12-06T14:00:00.5Z"})
	if !strings.Contains(got, "--since '2026-12-06T14:00:00.5Z'") || strings.Contains(got, "'1h'") ||
		!strings.HasSuffix(got, "2>&1 | { grep -E -a -e 'ERR' || true; }") {
		t.Errorf("got %q", got)
	}
}

func TestBuildFileCmd(t *testing.T) {
	first := buildFileCmd(mustPlanLogs(t, core.LogsRequest{File: "/var/log/my app.log", Lines: 10}), nil)
	for _, w := range []string{"f='/var/log/my app.log'", `printf '\036STAT`, `tail -n 10 -- "$f"`} {
		if !strings.Contains(first, w) {
			t.Errorf("first read lacks %q:\n%s", w, first)
		}
	}
	if strings.Contains(first, "tail -c +") {
		t.Errorf("no cursor, but offset read:\n%s", first)
	}
	next := buildFileCmd(mustPlanLogs(t, core.LogsRequest{File: "/v.log", Grep: "ERR"}), &logCursor{inode: "2049:77", offset: 1000})
	for _, w := range []string{`'2049:77'`, "tail -c +1001", "-ge 1000", "grep -E -a -e 'ERR'"} {
		if !strings.Contains(next, w) {
			t.Errorf("incremental read lacks %q:\n%s", w, next)
		}
	}
}

func TestCheckCmdIsPlainRead(t *testing.T) {
	for _, req := range []core.LogsRequest{
		{File: "/var/log/syslog"}, {Docker: "web", Grep: "x"}, {Unit: "nginx"}, {Journal: true},
	} {
		c := checkCmd(mustPlanLogs(t, req))
		for _, bad := range []string{";", "&&", "$(", "`", ">"} {
			if strings.Contains(c, bad) {
				t.Errorf("guard command %q contains %q", c, bad)
			}
		}
	}
}

const journalFixture = `{"__CURSOR":"s=a;i=1","__REALTIME_TIMESTAMP":"1796565731000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"error: kex_exchange_identification: read: Connection reset by peer","_SYSTEMD_UNIT":"ssh.service"}
{"__CURSOR":"s=a;i=2","__REALTIME_TIMESTAMP":"1796565732000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for deploy from 10.0.0.5 port 4242 ssh2","_SYSTEMD_UNIT":"ssh.service"}
{"__CURSOR":"s=a;i=3","__REALTIME_TIMESTAMP":"1796565733000000","PRIORITY":"4","SYSLOG_IDENTIFIER":"kernel","MESSAGE":"low memory"}
-- cursor: s=a;i=3
`

func TestProcessJournalOutput(t *testing.T) {
	p := mustPlanLogs(t, core.LogsRequest{Unit: "ssh"})
	oc := processLogs(p, journalFixture, nil)
	if len(oc.recs) != 3 || !oc.hasNext || oc.next.journal != "s=a;i=3" {
		t.Fatalf("recs=%d next=%+v", len(oc.recs), oc.next)
	}
	if oc.recs[0].Level != logpat.LevelError || oc.recs[2].Level != logpat.LevelWarn || oc.recs[0].Source != "sshd" {
		t.Errorf("records: %+v", oc.recs)
	}
	// Nothing new after the cursor: the position is kept.
	oc = processLogs(p, "-- cursor: s=a;i=3\n", &logCursor{journal: "s=a;i=3"})
	if len(oc.recs) != 0 || oc.next.journal != "s=a;i=3" {
		t.Errorf("empty read: %+v", oc)
	}
	oc = processLogs(p, "", &logCursor{journal: "s=a;i=9"})
	if oc.next.journal != "s=a;i=9" {
		t.Errorf("cursor lost on empty output: %+v", oc.next)
	}
}

const dockerFixture = `2026-12-06T14:00:01.100000000Z {"level":"info","msg":"ready"}
2026-12-06T14:00:02.200000000Z {"level":"error","msg":"db down"}
2026-12-06T14:00:02.200000000Z   at pool.connect (db.js:10)
2026-12-06T14:00:03.300000000Z plain line
`

func TestProcessDockerOutput(t *testing.T) {
	p := mustPlanLogs(t, core.LogsRequest{Docker: "web"})
	oc := processLogs(p, dockerFixture, nil)
	if len(oc.recs) != 3 || oc.next.stamp != "2026-12-06T14:00:03.300000000Z" {
		t.Fatalf("recs=%d next=%+v", len(oc.recs), oc.next)
	}
	if oc.recs[1].Level != logpat.LevelError || oc.recs[1].Lines != 2 {
		t.Errorf("error record: %+v", oc.recs[1])
	}
	// --since is inclusive: lines at or before the cursor are dropped.
	oc = processLogs(p, dockerFixture, &logCursor{stamp: "2026-12-06T14:00:02.200000000Z"})
	if len(oc.recs) != 1 || oc.recs[0].Msg != "plain line" {
		t.Errorf("after cursor: %+v", oc.recs)
	}
	oc = processLogs(p, dockerFixture, &logCursor{stamp: "2026-12-06T14:00:03.300000000Z"})
	if len(oc.recs) != 0 || oc.next.stamp != "2026-12-06T14:00:03.300000000Z" {
		t.Errorf("nothing new: %+v", oc)
	}
}

func TestProcessFileOutputRotation(t *testing.T) {
	p := mustPlanLogs(t, core.LogsRequest{File: "/x.log"})
	body := "\x1eSTAT 2049:10 120\nline one\nline two\n"
	oc := processLogs(p, body, nil)
	if len(oc.recs) != 2 || oc.next.inode != "2049:10" || oc.next.offset != 120 || oc.rotated {
		t.Fatalf("first: %+v", oc)
	}
	oc = processLogs(p, "\x1eSTAT 2049:10 150\nmore\n", &logCursor{inode: "2049:10", offset: 120})
	if oc.rotated || oc.next.offset != 150 {
		t.Errorf("append: %+v", oc)
	}
	oc = processLogs(p, "\x1eSTAT 2049:11 30\nnew\n", &logCursor{inode: "2049:10", offset: 120})
	if !oc.rotated {
		t.Error("new inode must count as rotated")
	}
	oc = processLogs(p, "\x1eSTAT 2049:10 30\nnew\n", &logCursor{inode: "2049:10", offset: 120})
	if !oc.rotated {
		t.Error("shrunk file must count as rotated")
	}
}

func TestJournalCursorTrailer(t *testing.T) {
	c, rest := journalCursor("a\nb\n-- cursor: s=1\n")
	if c != "s=1" || rest != "a\nb\n" {
		t.Errorf("%q %q", c, rest)
	}
	if c, rest = journalCursor("text -- cursor: not a trailer\n"); c != "" || rest == "" {
		t.Errorf("inline text mistaken for trailer: %q %q", c, rest)
	}
}
