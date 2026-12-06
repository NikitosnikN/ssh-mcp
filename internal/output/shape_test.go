package output

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.WriteFile(p, []byte(got+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("missing golden %s (run with -update): %v", p, err)
	}
	if strings.TrimSuffix(string(want), "\n") != got {
		t.Errorf("golden %s mismatch\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func readSample(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+".in"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var fullOpts = ShapeOpts{MaxLines: 60, MaxBytes: 8 << 10, CollapseTables: true, Dedupe: true, Redact: true}

func TestShapeGolden(t *testing.T) {
	for _, name := range []string{
		"apt", "docker_pull", "journal", "ss_tlnp", "docker_ps", "df_h",
		"ls_color", "env", "secrets",
	} {
		t.Run(name, func(t *testing.T) {
			in := readSample(t, name)
			sh := Shape(in, fullOpts)
			golden(t, "shape_"+name, sh.Text)
			if sh.RawBytes != len(in) || sh.Bytes != len(sh.Text) {
				t.Errorf("sizes: raw=%d/%d bytes=%d/%d", sh.RawBytes, len(in), sh.Bytes, len(sh.Text))
			}
		})
	}
}

func genLog(n int) string {
	var sb strings.Builder
	for i := 1; i <= n; i++ {
		if i == n/2 {
			fmt.Fprintf(&sb, "2026-12-06T10:00:00Z ERROR failed to process job %d: timeout\n", i)
			continue
		}
		fmt.Fprintf(&sb, "2026-12-06T10:00:00Z INFO worker-%d processed job %d\n", i%8, i)
	}
	return sb.String()
}

func TestShapeBigLogTruncation(t *testing.T) {
	in := genLog(10000)
	sh := Shape([]byte(in), ShapeOpts{MaxLines: 60, MaxBytes: 8 << 10, OutID: "o12"})
	golden(t, "shape_biglog", sh.Text)
	if !sh.Truncated || sh.Lines != 10000 {
		t.Fatalf("truncated=%v lines=%d", sh.Truncated, sh.Lines)
	}
	got := strings.Split(sh.Text, "\n")
	if len(got) > 60 {
		t.Errorf("%d lines, want <= 60", len(got))
	}
	if sh.Bytes > 8<<10 {
		t.Errorf("%d bytes, want <= 8192", sh.Bytes)
	}
	marker := ""
	for _, l := range got {
		if strings.HasPrefix(l, "… ") {
			marker = l
		}
	}
	want := fmt.Sprintf("… %d lines omitted [out:o12] …", sh.OmittedLines)
	if marker != want {
		t.Errorf("marker %q, want %q", marker, want)
	}
	if sh.OmittedLines+len(got)-1 != 10000 {
		t.Errorf("omitted %d + kept %d != 10000", sh.OmittedLines, len(got)-1)
	}
	if !strings.HasSuffix(sh.Text, "job 10000") {
		t.Errorf("tail lost: %q", got[len(got)-1])
	}
}

func TestShapeLineLimitsOnly(t *testing.T) {
	var sb strings.Builder
	for i := 1; i <= 100; i++ {
		fmt.Fprintf(&sb, "line %d\n", i)
	}
	sh := Shape([]byte(sb.String()), ShapeOpts{MaxLines: 10, OutID: "o1"})
	lines := strings.Split(sh.Text, "\n")
	if len(lines) != 10 {
		t.Fatalf("got %d lines: %v", len(lines), lines)
	}
	// 1/3 head, 2/3 tail of the 9 non-marker lines
	if lines[0] != "line 1" || lines[2] != "line 3" || lines[3] != "… 91 lines omitted [out:o1] …" || lines[9] != "line 100" {
		t.Errorf("unexpected shape: %v", lines)
	}
	if sh.OmittedLines != 91 {
		t.Errorf("omitted=%d", sh.OmittedLines)
	}
}

func TestShapeNoTruncation(t *testing.T) {
	sh := Shape([]byte("a\nb\nc\n"), ShapeOpts{MaxLines: 3, MaxBytes: 100})
	if sh.Text != "a\nb\nc" || sh.Truncated || sh.OmittedLines != 0 {
		t.Errorf("%+v", sh)
	}
	if got := Shape(nil, ShapeOpts{}); got.Text != "" || got.Lines != 0 {
		t.Errorf("empty: %+v", got)
	}
}

func TestShapeBytesUTF8(t *testing.T) {
	// One huge line of multi-byte runes: must be cut on rune boundaries.
	in := strings.Repeat("日本語€", 5000)
	sh := Shape([]byte(in), ShapeOpts{MaxLines: 10, MaxBytes: 1000})
	if !utf8.ValidString(sh.Text) {
		t.Fatal("invalid UTF-8 after cut")
	}
	if sh.Bytes > 1000 {
		t.Errorf("bytes=%d", sh.Bytes)
	}
	if !strings.Contains(sh.Text, "bytes cut") {
		t.Errorf("no cut marker: %q", sh.Text[:80])
	}
	// Many short multi-byte lines under a byte budget.
	in = strings.Repeat("ü€ line\n", 500)
	sh = Shape([]byte(in), ShapeOpts{MaxBytes: 300, Dedupe: false})
	if !utf8.ValidString(sh.Text) || !sh.Truncated {
		t.Errorf("valid=%v trunc=%v", utf8.ValidString(sh.Text), sh.Truncated)
	}
}

func TestShapeKeepHeaders(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("PID COMMAND\n")
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&sb, "%d proc%d\n", i, i)
	}
	sh := Shape([]byte(sb.String()), ShapeOpts{MaxLines: 3, KeepHeaders: true, OutID: "o2"})
	lines := strings.Split(sh.Text, "\n")
	if lines[0] != "PID COMMAND" {
		t.Errorf("header lost: %v", lines)
	}
	sh = Shape([]byte(sb.String()), ShapeOpts{MaxLines: 3, OutID: "o2"})
	if strings.HasPrefix(sh.Text, "PID COMMAND") {
		t.Errorf("header kept without KeepHeaders: %q", sh.Text)
	}
}

func TestShapeSteps(t *testing.T) {
	tests := []struct {
		name string
		in   string
		o    ShapeOpts
		want string
	}{
		{"ansi", "\x1b[31mred\x1b[0m \x1b]0;title\x07ok\x1b[2K", ShapeOpts{}, "red ok"},
		{"osc st", "a\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\b", ShapeOpts{}, "alinkb"},
		{"control", "a\x00b\x07c\x7fd\te", ShapeOpts{}, "abcd\te"},
		{"stray esc at end", "abc\x1b", ShapeOpts{}, "abc"},
		{"cr progress", "10%\r50%\r100%\ndone\n", ShapeOpts{}, "100%\ndone"},
		{"crlf", "a\r\nb\r\n", ShapeOpts{}, "a\nb"},
		{"cr then blank tail", "x\ry\r\n", ShapeOpts{}, "y"},
		{"blank squeeze", "\n\na\n\n\n\nb\n\n", ShapeOpts{}, "a\n\nb"},
		{"trailing ws", "a   \nb\t\n", ShapeOpts{}, "a\nb"},
		{"dedupe", "x\nx\nx\ny\nx\n", ShapeOpts{Dedupe: true}, "x (×3)\ny\nx"},
		{"dedupe off", "x\nx\n", ShapeOpts{}, "x\nx"},
		{"not tabular", "hello  world\nfoo  bar\n", ShapeOpts{CollapseTables: true}, "hello  world\nfoo  bar"},
		{"tabular", "a   b   c\nd   e   f\ng   h   i\n", ShapeOpts{CollapseTables: true}, "a b c\nd e f\ng h i"},
		{"tabular keeps indent", "  a   b   c\n  d   e   f\n  g   h   i\n", ShapeOpts{CollapseTables: true}, "  a b c\n  d e f\n  g h i"},
		{"invalid utf8", "a\xffb", ShapeOpts{}, "ab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Shape([]byte(tt.in), tt.o).Text; got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRedact(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"aws id", "id AKIAIOSFODNN7EXAMPLE end", "id «redacted» end"},
		{"ghp", "t=ghp_abcdefghijklmnopqrstuvwxyz0123456789", "t=«redacted»"},
		{"gho", "gho_abcdefghijklmnopqrstuvwxyz0123456789 x", "«redacted» x"},
		{"github_pat", "github_pat_11ABCDEFG0abcdefghijklmnop_qrstuv", "«redacted»"},
		{"slack", "xoxb-123456789012-abcdefghij", "«redacted»"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig_nature", "«redacted»"},
		{"bearer", "Authorization: Bearer abcdef0123456789", "Authorization: Bearer «redacted»"},
		{"password=", "mysql --password=s3cret -u root", "mysql --password=«redacted» -u root"},
		{"passwd:", "passwd: topsecret", "passwd: «redacted»"},
		{"secret=", "secret=abc123 ok", "secret=«redacted» ok"},
		{"quoted", `password="a b c" rest`, `password=«redacted» rest`},
		{"env token", "GITHUB_TOKEN=abcdef", "GITHUB_TOKEN=«redacted»"},
		{"env key", "AWS_SECRET_ACCESS_KEY=wJal/rXU", "AWS_SECRET_ACCESS_KEY=«redacted»"},
		{"env password", "DB_PASSWORD=hunter2", "DB_PASSWORD=«redacted»"},
		{"env plain", "PATH=/usr/bin HOME=/root", "PATH=/usr/bin HOME=/root"},
		{"pem", "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\nabc\n-----END RSA PRIVATE KEY-----\nb", "a\n«redacted»\nb"},
		{"pem unterminated", "x\n-----BEGIN PRIVATE KEY-----\nMIIE", "x\n«redacted»"},
		{"nothing", "all fine, token count 5", "all fine, token count 5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Redact(tt.in); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEstimateTokens(t *testing.T) {
	for in, want := range map[string]int{"": 0, "a": 1, strings.Repeat("a", 7): 2, strings.Repeat("a", 35): 10} {
		if got := EstimateTokens(in); got != want {
			t.Errorf("EstimateTokens(%d bytes) = %d, want %d", len(in), got, want)
		}
	}
}

func TestTruncateBytes(t *testing.T) {
	if got := TruncateBytes("hello", 10); got != "hello" {
		t.Error(got)
	}
	got := TruncateBytes("日本語日本語", 10)
	if !utf8.ValidString(got) || len(got) > 10 || !strings.HasSuffix(got, "…") {
		t.Errorf("%q", got)
	}
}

// BenchmarkShapeReduction reports the byte reduction achieved on the samples.
func BenchmarkShapeReduction(b *testing.B) {
	names := []string{"apt", "docker_pull", "journal", "ss_tlnp", "docker_ps", "df_h", "ls_color", "env"}
	ins := map[string][]byte{}
	for _, n := range names {
		bs, err := os.ReadFile(filepath.Join("testdata", n+".in"))
		if err != nil {
			b.Fatal(err)
		}
		ins[n] = bs
	}
	ins["biglog"] = []byte(genLog(10000))
	names = append(names, "biglog")
	for _, n := range names {
		b.Run(n, func(b *testing.B) {
			var sh Shaped
			for i := 0; i < b.N; i++ {
				sh = Shape(ins[n], fullOpts)
			}
			b.ReportMetric(100*(1-float64(sh.Bytes)/float64(sh.RawBytes)), "%saved")
			b.SetBytes(int64(len(ins[n])))
		})
	}
}
