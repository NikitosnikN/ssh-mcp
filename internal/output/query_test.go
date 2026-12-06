package output

import (
	"fmt"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func numbered(n int) string {
	var sb strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&sb, "line %d\n", i)
	}
	return sb.String()
}

func TestQuery(t *testing.T) {
	s, _ := newTestStore(t, 0, 0)
	ss := mustSession(t, s, "s1")
	o := writeOut(t, ss, "cmd", numbered(300), "boom: failed\nok\nfailure again\n", 0)
	logs := writeOut(t, ss, "logs", "a\nERROR one\nb\nc\nd\ne\nf\nERROR two\nERROR three\ng\n", "", 0)

	tests := []struct {
		name string
		o    *Output
		req  core.OutputRequest
		want string
	}{
		{"range", o, core.OutputRequest{Lines: "200-203"}, "line 200\nline 201\nline 202\nline 203"},
		{"last", o, core.OutputRequest{Lines: "-3"}, "line 298\nline 299\nline 300"},
		{"open end", o, core.OutputRequest{Lines: "298-"}, "line 298\nline 299\nline 300"},
		{"single", o, core.OutputRequest{Lines: "7"}, "line 7"},
		{"range past end", o, core.OutputRequest{Lines: "299-999"}, "line 299\nline 300"},
		{"range outside", o, core.OutputRequest{Lines: "900-950"}, "no lines in range (stdout has 300 lines)"},
		{"grep plain", logs, core.OutputRequest{Grep: "ERROR"}, "2:ERROR one\n8:ERROR two\n9:ERROR three"},
		{"grep context", logs, core.OutputRequest{Grep: "ERROR", Context: 1},
			"1-a\n2:ERROR one\n3-b\n--\n7-f\n8:ERROR two\n9:ERROR three\n10-g"},
		{"grep context 2 merges", logs, core.OutputRequest{Grep: "ERROR", Context: 2},
			"1-a\n2:ERROR one\n3-b\n4-c\n--\n6-e\n7-f\n8:ERROR two\n9:ERROR three\n10-g"},
		{"grep no match", logs, core.OutputRequest{Grep: "zzz"}, "no matches"},
		{"grep regexp", logs, core.OutputRequest{Grep: "^ERROR (one|three)$"}, "2:ERROR one\n9:ERROR three"},
		{"grep within lines", logs, core.OutputRequest{Grep: "ERROR", Lines: "5-"}, "8:ERROR two\n9:ERROR three"},
		{"grep stderr", o, core.OutputRequest{Grep: "fail", Stream: "stderr"}, "1:boom: failed\n3:failure again"},
		{"stderr plain", o, core.OutputRequest{Stream: "stderr"}, "boom: failed\nok\nfailure again"},
		{"both", logs, core.OutputRequest{Grep: "ERROR one", Stream: "both"}, "stdout:\n2:ERROR one"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Query(tt.o, tt.req, 100)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

func TestQueryBothStreams(t *testing.T) {
	s, _ := newTestStore(t, 0, 0)
	o := writeOut(t, mustSession(t, s, "s1"), "c", "out line\n", "err line\n", 0)
	got, err := Query(o, core.OutputRequest{Stream: "both"}, 50)
	if err != nil {
		t.Fatal(err)
	}
	if got != "stdout:\nout line\nstderr:\nerr line" {
		t.Errorf("%q", got)
	}
}

func TestQueryTruncatesAndRedacts(t *testing.T) {
	s, _ := newTestStore(t, 0, 0)
	ss := mustSession(t, s, "s1")
	o := writeOut(t, ss, "c", numbered(1000)+"DB_PASSWORD=hunter2\n", "", 0)
	got, err := Query(o, core.OutputRequest{Lines: "1-"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(got, "\n")
	if len(lines) > 30 || !strings.Contains(got, "lines omitted [out:"+o.ID+"]") {
		t.Errorf("not truncated: %d lines", len(lines))
	}
	if !strings.HasSuffix(got, "DB_PASSWORD=«redacted»") {
		t.Errorf("secret leaked or tail lost: %q", lines[len(lines)-1])
	}
}

func TestQueryLargeStreamedOutput(t *testing.T) {
	s, _ := newTestStore(t, 0, 1024)
	ss := mustSession(t, s, "s1")
	o := writeOut(t, ss, "c", numbered(20000), "", 0)
	if !o.stdout.spilled {
		t.Fatal("expected a streamed output")
	}
	got, err := Query(o, core.OutputRequest{Lines: "15000-15002"}, 100)
	if err != nil || got != "line 15000\nline 15001\nline 15002" {
		t.Errorf("%q %v", got, err)
	}
	got, _ = Query(o, core.OutputRequest{Lines: "-2"}, 100)
	if got != "line 19999\nline 20000" {
		t.Errorf("%q", got)
	}
	got, _ = Query(o, core.OutputRequest{Grep: `^line 1234\d$`}, 100)
	if strings.Count(got, "\n") != 9 {
		t.Errorf("%q", got)
	}
	// plain read of a spilled stream is shaped from the windows
	got, _ = Query(o, core.OutputRequest{}, 20)
	if !strings.Contains(got, "lines omitted") || !strings.HasSuffix(got, "line 20000") {
		t.Errorf("%q", got)
	}
}

func TestQueryJQ(t *testing.T) {
	s, _ := newTestStore(t, 0, 0)
	ss := mustSession(t, s, "s1")
	docker := `[{"Names":"web","State":"running","N":1},{"Names":"db","State":"exited","N":22},{"Names":"cache","State":"exited","N":333}]`
	jo := writeOut(t, ss, "docker inspect", docker, "", 0)
	jl := writeOut(t, ss, "docker ps --format json",
		`{"Names":"web","State":"running"}`+"\n"+`{"Names":"db","State":"exited"}`+"\n\n"+`{"Names":"cache","State":"exited"}`+"\n", "", 0)
	text := writeOut(t, ss, "plain", "not json\n", "", 0)
	empty := writeOut(t, ss, "none", "", "", 0)
	big := writeOut(t, ss, "bigint", `{"id":12345678901234567890,"f":1.5}`, "", 0)

	tests := []struct {
		name    string
		o       *Output
		jq      string
		want    string
		wantErr string
	}{
		{"select names", jo, `.[] | select(.State != "running") | .Names`, "db\ncache", ""},
		{"count", jo, `length`, "3", ""},
		{"object out", jo, `.[0]`, `{"N":1,"Names":"web","State":"running"}`, ""},
		{"sum", jo, `map(.N) | add`, "356", ""},
		{"jsonl", jl, `select(.State == "exited") | .Names`, "db\ncache", ""},
		{"jsonl slurp", jl, `[.Names] | length`, "1\n1\n1", ""},
		{"no results", jo, `.[] | select(.N > 1000)`, "no results", ""},
		{"bignum", big, `.id`, "12345678901234567890", ""},
		{"float", big, `.f`, "1.5", ""},
		{"bad jq", jo, `.[`, "", "jq:"},
		{"runtime error", jo, `.[0] | error("bad")`, "", "bad"},
		{"not json", text, `.`, "", "not valid JSON"},
		{"empty", empty, `.`, "", "empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Query(tt.o, core.OutputRequest{JQ: tt.jq}, 50)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err %v, want containing %q", err, tt.wantErr)
				}
				if ce, ok := err.(*core.Error); !ok || ce.Code != core.ErrBadRequest {
					t.Errorf("error type %T", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestQueryErrors(t *testing.T) {
	s, _ := newTestStore(t, 0, 0)
	o := writeOut(t, mustSession(t, s, "s1"), "c", "a\n", "", 0)
	tests := []struct {
		name string
		req  core.OutputRequest
	}{
		{"bad regexp", core.OutputRequest{Grep: "("}},
		{"bad stream", core.OutputRequest{Stream: "nope"}},
		{"bad range", core.OutputRequest{Lines: "x-y"}},
		{"reversed range", core.OutputRequest{Lines: "10-5"}},
		{"zero range", core.OutputRequest{Lines: "0-5"}},
		{"neg context", core.OutputRequest{Grep: "a", Context: -1}},
		{"jq+grep", core.OutputRequest{JQ: ".", Grep: "a"}},
		{"jq both", core.OutputRequest{JQ: ".", Stream: "both"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Query(o, tt.req, 10)
			ce, ok := err.(*core.Error)
			if !ok || ce.Code != core.ErrBadRequest {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestQueryEvicted(t *testing.T) {
	s, _ := newTestStore(t, 0, 0)
	ss := mustSession(t, s, "s1")
	o := writeOut(t, ss, "c", "a\n", "", 0)
	s.RemoveSession("s1")
	if _, err := Query(o, core.OutputRequest{}, 10); err == nil {
		t.Error("expected error")
	}
}
