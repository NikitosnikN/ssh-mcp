package logpat

import (
	"strings"
	"testing"
)

const pyTB = `2026-12-06 14:02:11,123 ERROR worker: job 77 failed
Traceback (most recent call last):
  File "/app/worker.py", line 42, in handle
    result = process(job)
  File "/app/worker.py", line 81, in process
    return client.fetch(job.url, timeout=5)
requests.exceptions.ConnectionError: HTTPSConnectionPool(host='api.example.com', port=443): Max retries exceeded
2026-12-06 14:02:12,000 INFO worker: next job`

func TestPythonTracebackStaysAttached(t *testing.T) {
	recs := ParseLines(strings.Split(pyTB, "\n"), Options{})
	if len(recs) != 2 {
		t.Fatalf("want 2 records, got %d: %+v", len(recs), recs)
	}
	r := recs[0]
	if r.Lines != 7 || len(r.Cont) != 6 || r.Level != LevelError {
		t.Errorf("record: lines=%d cont=%d level=%v", r.Lines, len(r.Cont), r.Level)
	}
	if !strings.HasPrefix(r.Key(), "requests.exceptions.ConnectionError:") {
		t.Errorf("key line %q", r.Key())
	}
	if recs[1].Level != LevelInfo || recs[1].Lines != 1 {
		t.Errorf("next record: %+v", recs[1])
	}
}

func TestTracebacksWithDifferentFramesGroup(t *testing.T) {
	a := strings.ReplaceAll(pyTB, "line 42", "line 44")
	b := strings.ReplaceAll(strings.ReplaceAll(pyTB, "job 77", "job 91"), "line 81", "line 83")
	lines := strings.Split(a+"\n"+b, "\n")
	res := Group(ParseLines(lines, Options{}), GroupOptions{})
	var tb *Cluster
	for i := range res.Clusters {
		if res.Clusters[i].Count == 2 {
			tb = &res.Clusters[i]
		}
	}
	if tb == nil {
		t.Fatalf("tracebacks did not group: %+v", res.Clusters)
	}
	out := Render(res, RenderOptions{})
	if !strings.Contains(out, "↳ requests.exceptions.ConnectionError") || strings.Contains(out, "File \"/app/worker.py\"") {
		t.Errorf("render:\n%s", out)
	}
}

func TestSingleTracebackKeepsTail(t *testing.T) {
	res := Group(ParseLines(strings.Split(pyTB, "\n")[:7], Options{}), GroupOptions{})
	out := Render(res, RenderOptions{})
	for _, want := range []string{"E 2026-12-06 14:02:11,123 ERROR worker: job 77 failed", "… 3 lines", "requests.exceptions.ConnectionError"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestJavaStackAttached(t *testing.T) {
	lines := []string{
		"2026-12-06 14:02:11.123 ERROR [main] com.acme.Server - failed to start",
		"java.lang.IllegalStateException: port in use",
		"\tat com.acme.Server.start(Server.java:42)",
		"\tat com.acme.Main.main(Main.java:10)",
		"Caused by: java.net.BindException: Address already in use",
		"\tat sun.nio.ch.Net.bind0(Native Method)",
		"\t... 2 more",
		"2026-12-06 14:02:12.000 INFO [main] com.acme.Server - retrying",
	}
	recs := ParseLines(lines, Options{})
	if len(recs) != 2 || recs[0].Lines != 7 {
		t.Fatalf("records: %d (first lines=%d)", len(recs), recs[0].Lines)
	}
	if !strings.HasPrefix(recs[0].Key(), "Caused by: java.net.BindException") {
		t.Errorf("key %q", recs[0].Key())
	}
}

func TestIndentedContinuationWithoutTimestamps(t *testing.T) {
	lines := []string{
		"error: something exploded",
		"    at module.fn (/srv/app/index.js:10:5)",
		"    at Object.<anonymous> (/srv/app/index.js:20:1)",
		"warn: unrelated",
	}
	recs := ParseLines(lines, Options{})
	if len(recs) != 2 || recs[0].Lines != 3 || recs[0].Level != LevelError {
		t.Fatalf("records: %+v", recs)
	}
}

func TestUnstampedLinesJoinStampedRecord(t *testing.T) {
	lines := []string{
		"2026-12-06 14:00:00 ERROR app: query failed:",
		"SELECT * FROM t",
		"WHERE id = 1",
		"2026-12-06 14:00:01 INFO app: ok",
	}
	recs := ParseLines(lines, Options{})
	if len(recs) != 2 || recs[0].Lines != 3 {
		t.Fatalf("records: %d, lines=%d", len(recs), recs[0].Lines)
	}
}

func TestContinuationCapKeepsCount(t *testing.T) {
	lines := []string{"2026-12-06 14:00:00 ERROR app: huge trace"}
	for i := 0; i < 500; i++ {
		lines = append(lines, "    at frame"+strings.Repeat("x", i%7))
	}
	recs := ParseLines(lines, Options{MaxCont: 10})
	if len(recs) != 1 || recs[0].Lines != 501 || len(recs[0].Cont) != 10 {
		t.Fatalf("lines=%d cont=%d", recs[0].Lines, len(recs[0].Cont))
	}
}

func TestRedactHookAppliesBeforeTemplates(t *testing.T) {
	o := Options{Redact: func(s string) string { return strings.ReplaceAll(s, "hunter2", "«redacted»") }}
	recs := ParseLines([]string{"Dec  6 14:00:00 h app[1]: login with password hunter2 failed"}, o)
	if strings.Contains(recs[0].Raw, "hunter2") || strings.Contains(recs[0].Masked, "hunter2") {
		t.Errorf("secret leaked: %+v", recs[0])
	}
}

func TestDockerStampsAndJSON(t *testing.T) {
	lines := []string{
		`2026-12-06T14:02:11.123456789Z {"level":"error","msg":"db down","error":"timeout"}`,
		`2026-12-06T14:02:12.000000000Z plain text line`,
	}
	recs := ParseLines(lines, Options{Docker: true})
	if len(recs) != 2 {
		t.Fatalf("records: %d", len(recs))
	}
	if recs[0].Level != LevelError || recs[0].Msg != "db down: timeout" || recs[0].Clock != "14:02" {
		t.Errorf("json record: %+v", recs[0])
	}
	if recs[1].Msg != "plain text line" || recs[1].Clock != "14:02" {
		t.Errorf("plain record: %+v", recs[1])
	}
}

func TestJournalJSONRecord(t *testing.T) {
	line := `{"__CURSOR":"s=abc;i=5","__REALTIME_TIMESTAMP":"1796565731000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"error: kex_exchange_identification: read: Connection reset by peer","_SYSTEMD_UNIT":"ssh.service"}`
	recs := ParseLines([]string{line}, Options{})
	if len(recs) != 1 {
		t.Fatal("no record")
	}
	r := recs[0]
	if r.Cursor != "s=abc;i=5" || r.Source != "sshd" || r.Level != LevelError || r.Clock == "" {
		t.Errorf("record: %+v", r)
	}
	if !strings.HasPrefix(r.Msg, "error: kex_exchange") {
		t.Errorf("msg %q", r.Msg)
	}
}

func TestBlankAndBannerLinesIgnored(t *testing.T) {
	recs := ParseLines([]string{"", "-- Logs begin at Mon --", "  ", "-- No entries --", "\x1b[31mred\x1b[0m line"}, Options{})
	if len(recs) != 1 || recs[0].Msg != "red line" {
		t.Fatalf("records: %+v", recs)
	}
}
