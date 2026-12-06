package logpat

import "testing"

func TestParseLevel(t *testing.T) {
	tests := []struct {
		in   string
		want Level
		ok   bool
	}{
		{"warn", LevelWarn, true}, {"WARNING", LevelWarn, true}, {"Err", LevelError, true},
		{"error", LevelError, true}, {"fatal", LevelCrit, true}, {"emerg", LevelCrit, true},
		{"3", LevelError, true}, {"7", LevelDebug, true}, {"info", LevelInfo, true},
		{"trace", LevelTrace, true}, {" notice ", LevelNotice, true},
		{"loud", LevelUnknown, false}, {"", LevelUnknown, false},
	}
	for _, tt := range tests {
		got, ok := ParseLevel(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("ParseLevel(%q) = %v,%v want %v,%v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestLevelOrderAndFilter(t *testing.T) {
	order := []Level{LevelTrace, LevelDebug, LevelInfo, LevelNotice, LevelWarn, LevelError, LevelCrit}
	for i := 1; i < len(order); i++ {
		if order[i] <= order[i-1] {
			t.Errorf("%v not above %v", order[i], order[i-1])
		}
	}
	if !LevelUnknown.AtLeast(LevelInfo) || LevelUnknown.AtLeast(LevelWarn) {
		t.Error("unknown must count as info")
	}
	if !LevelError.AtLeast(LevelWarn) || LevelInfo.AtLeast(LevelWarn) {
		t.Error("AtLeast ordering")
	}
	for l, want := range map[Level]string{LevelWarn: "warning", LevelError: "err", LevelCrit: "crit", LevelInfo: "info", LevelDebug: "debug"} {
		if got, _ := l.JournalPriority(); got != want {
			t.Errorf("JournalPriority(%v) = %q want %q", l, got, want)
		}
	}
	if _, ok := LevelUnknown.JournalPriority(); ok {
		t.Error("unknown has no journal priority")
	}
	if LevelError.Short() != "E" || LevelWarn.Short() != "W" || LevelCrit.Short() != "C" || LevelUnknown.Short() != "" {
		t.Error("Short tags")
	}
}

func TestLineLevels(t *testing.T) {
	tests := []struct {
		name string
		line string
		opt  Options
		want Level
	}{
		{"syslog sshd error", "Dec  6 14:02:11 web1 sshd[812]: error: kex_exchange_identification: read: Connection reset by peer", Options{}, LevelError},
		{"syslog plain", "Dec  6 14:02:11 web1 sshd[812]: Accepted publickey for deploy from 10.0.0.1 port 5555 ssh2", Options{}, LevelUnknown},
		{"python", "2026-12-06 14:02:11,123 ERROR worker: boom", Options{}, LevelError},
		{"python warning", "2026-12-06 14:02:11,123 WARNING worker: slow", Options{}, LevelWarn},
		{"python bracket", "2026-12-06 14:02:11 [CRITICAL] db is gone", Options{}, LevelCrit},
		{"go logfmt", `time=2026-12-06T14:02:11Z level=warn msg="retrying"`, Options{}, LevelWarn},
		{"go stdlib", "2026/12/06 14:02:11 panic: runtime error: index out of range", Options{}, LevelCrit},
		{"nginx error", "2026/12/06 14:02:11 [error] 812#812: *1 open() failed", Options{}, LevelError},
		{"nginx warn", "2026/12/06 14:02:11 [warn] 812#812: *1 upstream", Options{}, LevelWarn},
		{"nginx emerg", "2026/12/06 14:02:11 [emerg] 812#812: bind() failed", Options{}, LevelCrit},
		{"java", "14:02:11.123 [main] ERROR com.acme.Server - failed to bind", Options{}, LevelError},
		{"java info", "2026-12-06 14:02:11.123  INFO 1 --- [main] com.acme.App : Started", Options{}, LevelInfo},
		{"glog", "E1206 14:02:11.123456   812 server.go:42] bad thing", Options{}, LevelError},
		{"syslog priority", "<27>Dec  6 14:02:11 web1 app[1]: something", Options{}, LevelError},
		{"docker json", `2026-12-06T14:02:11.000000000Z {"level":"error","msg":"x"}`, Options{Docker: true}, LevelError},
		{"json lvl", `{"lvl":"warn","msg":"x"}`, Options{}, LevelWarn},
		{"json severity", `{"severity":"CRITICAL","message":"x"}`, Options{}, LevelCrit},
		{"json pino number", `{"level":50,"msg":"x"}`, Options{}, LevelError},
		{"journal json", `{"__CURSOR":"s=1","PRIORITY":"4","MESSAGE":"low disk","SYSLOG_IDENTIFIER":"kernel"}`, Options{}, LevelWarn},
		{"kernel oom", "Dec  6 14:02:11 web1 kernel: [123.4] Out of memory: Killed process 77 (java)", Options{}, LevelError},
		{"systemd failure", "Dec  6 14:02:11 web1 systemd[1]: nginx.service: Failed with result 'exit-code'.", Options{}, LevelError},
		{"none", "hello world", Options{}, LevelUnknown},
		{"word inside text", "user said the info was wrong", Options{}, LevelUnknown},
	}
	for _, tt := range tests {
		recs := ParseLines([]string{tt.line}, tt.opt)
		if len(recs) != 1 {
			t.Errorf("%s: %d records", tt.name, len(recs))
			continue
		}
		if recs[0].Level != tt.want {
			t.Errorf("%s: level %v want %v (msg %q)", tt.name, recs[0].Level, tt.want, recs[0].Msg)
		}
	}
}
