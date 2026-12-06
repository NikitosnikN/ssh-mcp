package logpat

import (
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/output"
)

type reduction struct {
	rawTok, dedupeTok, logsTok int
	cappedTok                  int // what `run` returns today: dedupe plus the default 60 line / 8 KiB cap
	templates                  int
}

func measure(t testing.TB, lines []string, opt Options) reduction {
	t.Helper()
	raw := strings.Join(lines, "\n")
	// Baseline: what `run` sends today, the shaper with dedupe on and a
	// generous line cap, so nothing is truncated away.
	base := output.Shape([]byte(raw), output.ShapeOpts{Dedupe: true, Redact: true, CollapseTables: true})
	capped := output.Shape([]byte(raw), output.ShapeOpts{Dedupe: true, Redact: true, CollapseTables: true, MaxLines: 60, MaxBytes: 8 << 10, OutID: "o1"})
	res := Group(ParseLines(lines, opt), DefaultGroup())
	text := Render(res, RenderOptions{})
	return reduction{
		cappedTok: output.EstimateTokens(capped.Text),
		rawTok:    output.EstimateTokens(raw),
		dedupeTok: output.EstimateTokens(base.Text),
		logsTok:   output.EstimateTokens(text),
		templates: len(res.Clusters),
	}
}

func (r reduction) vsDedupe() float64 { return float64(r.dedupeTok) / float64(max(r.logsTok, 1)) }
func (r reduction) vsRaw() float64    { return float64(r.rawTok) / float64(max(r.logsTok, 1)) }

// TestReductionVsDedupe documents and guards the token savings: the 10k-line
// mixed fixture must shrink at least 10× against plain dedupe.
func TestReductionVsDedupe(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		opt   Options
		min   float64 // minimum factor vs dedupe
	}{
		{"mixed10k", mixed10k(), Options{}, 10},
		{"sshd", newGen(1).sshdNoise(3000), Options{}, 20},
		{"nginx_access", newGen(2).nginxAccess(3000), Options{}, 10},
		{"nginx_error", newGen(3).nginxError(2000), Options{}, 20},
		{"docker_json", newGen(4).dockerJSON(3000), Options{Docker: true}, 20},
		{"journal", newGen(5).journalNoise(3000), Options{}, 20},
		{"python", newGen(6).pyApp(2000), Options{}, 20},
	}
	for _, tc := range cases {
		r := measure(t, tc.lines, tc.opt)
		t.Logf("%-13s %6d lines: raw %7d tok, dedupe %7d tok, run-capped %5d tok, logs %5d tok (%3d templates) → %.0f× vs dedupe, %.1f× vs run-capped",
			tc.name, len(tc.lines), r.rawTok, r.dedupeTok, r.cappedTok, r.logsTok, r.templates, r.vsDedupe(), float64(r.cappedTok)/float64(max(r.logsTok, 1)))
		if r.vsDedupe() < tc.min {
			t.Errorf("%s: reduction vs dedupe %.1f× < %.0f×", tc.name, r.vsDedupe(), tc.min)
		}
	}
}

func BenchmarkSummarize10k(b *testing.B) {
	lines := mixed10k()
	text := strings.Join(lines, "\n")
	r := measure(b, lines, Options{})
	b.ReportMetric(r.vsDedupe(), "x-vs-dedupe")
	b.ReportMetric(r.vsRaw(), "x-vs-raw")
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, _ := Summarize(text, Options{}, DefaultGroup())
		_ = Render(res, RenderOptions{})
	}
}

func FuzzMaskAndLevel(f *testing.F) {
	for _, s := range []string{
		"", "Connection reset by 203.0.113.7 port 51234", "peer [2001:db8::1]:443", "::", ":::::", "1.2.3.4.5.6",
		"id 123e4567-e89b-12d3-a456-426614174000", `"` + strings.Repeat("a", 80) + `"`, "\x01\x01 12ms",
		"Dec  6 14:02:11 web1 sshd[812]: error: x", `{"level":50,"msg":"x"}`, `{"__CURSOR":"a","PRIORITY":"x"}`,
		"[ERROR] boom", "E1206 14:02:11.1 1 f.go:1] x", "<999>x", "0x", "a@b", "9999999999999999999999",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m := Mask(s)
		if strings.ContainsRune(s, '\x01') {
			return // protectMark inputs are not idempotent by design
		}
		if len(m) > len(s)*3+16 {
			t.Fatalf("mask grew %d -> %d: %q", len(s), len(m), s)
		}
		if m2 := Mask(m); Mask(m2) != m2 {
			t.Fatalf("Mask never converges: %q -> %q -> %q", s, m, m2)
		}
		for _, o := range []Options{{}, {Docker: true}} {
			recs := ParseLines([]string{s, s}, o)
			for _, r := range recs {
				if r.Level < LevelUnknown || r.Level > LevelCrit {
					t.Fatalf("level out of range: %v", r.Level)
				}
			}
			res := Group(recs, DefaultGroup())
			_ = Render(res, RenderOptions{MaxTemplates: 3, BudgetTokens: 50})
		}
	})
}

func FuzzParseLevel(f *testing.F) {
	for _, s := range []string{"", "warn", "WARNING", "7", "-1", "  err ", "\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		l, ok := ParseLevel(s)
		if ok && l == LevelUnknown {
			t.Fatalf("ParseLevel(%q) ok with unknown level", s)
		}
		_ = l.String()
		_ = l.Short()
	})
}
