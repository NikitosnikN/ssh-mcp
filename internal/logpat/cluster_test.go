package logpat

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("missing golden (run with -update): %v", err)
	}
	if strings.TrimRight(string(want), "\n") != got {
		t.Errorf("golden %s mismatch\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func TestGoldenFixtures(t *testing.T) {
	cases := []struct {
		name  string
		lines func() []string
		opt   Options
		ro    RenderOptions
	}{
		{"sshd", func() []string { return newGen(1).sshdNoise(400) }, Options{}, RenderOptions{}},
		{"nginx_access", func() []string { return newGen(2).nginxAccess(300) }, Options{}, RenderOptions{MaxTemplates: 8}},
		{"nginx_error", func() []string { return newGen(3).nginxError(200) }, Options{}, RenderOptions{}},
		{"docker_json", func() []string { return newGen(4).dockerJSON(200) }, Options{Docker: true}, RenderOptions{}},
		{"journal", func() []string { return newGen(5).journalNoise(300) }, Options{}, RenderOptions{Sort: SortTime}},
		{"python", func() []string { return newGen(6).pyApp(150) }, Options{}, RenderOptions{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Group(ParseLines(tc.lines(), tc.opt), DefaultGroup())
			golden(t, tc.name, Render(res, tc.ro))
		})
	}
}

func TestGroupCountsAndLevels(t *testing.T) {
	lines := []string{
		"Dec  6 14:02:11 web1 sshd[1]: Connection reset by 1.2.3.4 port 100",
		"Dec  6 14:03:11 web1 sshd[2]: Connection reset by 5.6.7.8 port 200",
		"Dec  6 14:05:11 web1 sshd[3]: Connection reset by 9.9.9.9 port 300",
		"Dec  6 14:06:00 web1 sshd[4]: error: maximum authentication attempts exceeded",
		"Dec  6 14:07:00 web1 cron[9]: job done",
	}
	res := Group(ParseLines(lines, Options{}), DefaultGroup())
	if res.Records != 5 || res.Lines != 5 || len(res.Clusters) != 3 {
		t.Fatalf("records=%d lines=%d clusters=%d", res.Records, res.Lines, len(res.Clusters))
	}
	var reset *Cluster
	for i := range res.Clusters {
		if strings.Contains(res.Clusters[i].Template, "Connection reset") {
			reset = &res.Clusters[i]
		}
	}
	if reset == nil || reset.Count != 3 || reset.First != "12-06 14:02" || reset.Last != "12-06 14:05" {
		t.Fatalf("reset cluster: %+v", reset)
	}
	if reset.Template != "Connection reset by <IP> port <NUM>" || reset.Source != "sshd" {
		t.Errorf("template %q source %q", reset.Template, reset.Source)
	}
	if res.ByLevel["error"] != 1 {
		t.Errorf("by level: %v", res.ByLevel)
	}
}

func TestMinLevelFilter(t *testing.T) {
	lines := []string{
		"2026-12-06 14:00:00 INFO a: fine",
		"2026-12-06 14:00:01 WARNING a: hmm",
		"2026-12-06 14:00:02 ERROR a: bad",
		"2026-12-06 14:00:03 DEBUG a: noisy",
		"2026-12-06 14:00:04 a: no level",
	}
	g := DefaultGroup()
	g.MinLevel = LevelWarn
	res := Group(ParseLines(lines, Options{}), g)
	if res.Records != 2 || res.Dropped != 3 {
		t.Fatalf("records=%d dropped=%d", res.Records, res.Dropped)
	}
	g.MinLevel = LevelInfo
	res = Group(ParseLines(lines, Options{}), g)
	if res.Records != 4 || res.Dropped != 1 {
		t.Fatalf("info filter: records=%d dropped=%d", res.Records, res.Dropped)
	}
}

func TestMergeWildcard(t *testing.T) {
	var lines []string
	for _, u := range []string{"root", "admin", "git", "test", "ubuntu"} {
		lines = append(lines, "Dec  6 14:00:00 h sshd[1]: Failed password for invalid user "+u+" from 1.1.1.1 port 22 ssh2")
	}
	res := Group(ParseLines(lines, Options{}), DefaultGroup())
	if len(res.Clusters) != 1 || res.Clusters[0].Count != 5 {
		t.Fatalf("clusters: %+v", res.Clusters)
	}
	if got := res.Clusters[0].Template; got != "Failed password for invalid user <*> from <IP> port <NUM> ssh2" {
		t.Errorf("template %q", got)
	}
	// Without merging every user is its own template.
	res = Group(ParseLines(lines, Options{}), GroupOptions{})
	if len(res.Clusters) != 5 {
		t.Errorf("unmerged clusters = %d", len(res.Clusters))
	}
}

func TestMergeKeepsDistinctMessages(t *testing.T) {
	lines := []string{
		"Dec  6 14:00:00 h app[1]: Started Session 1 of User deploy.",
		"Dec  6 14:00:00 h app[1]: Stopped Session 1 of User deploy.",
		"Dec  6 14:00:00 h app[1]: error: Disk is full on volume data",
		"Dec  6 14:00:00 h app[1]: Disk is healthy on volume data",
	}
	res := Group(ParseLines(lines, Options{}), DefaultGroup())
	if len(res.Clusters) != 4 {
		t.Errorf("first-token verbs and differing levels must not merge: %d clusters", len(res.Clusters))
	}
}

func TestSortOrders(t *testing.T) {
	lines := []string{
		"2026-12-06 14:00:00 INFO a: many 1",
		"2026-12-06 14:00:01 INFO a: many 2",
		"2026-12-06 14:00:02 INFO a: many 3",
		"2026-12-06 14:00:03 ERROR a: once",
		"2026-12-06 14:00:04 WARNING a: twice 1",
		"2026-12-06 14:00:05 WARNING a: twice 2",
	}
	res := Group(ParseLines(lines, Options{}), DefaultGroup())
	first := func(by string) string {
		cl := append([]Cluster(nil), res.Clusters...)
		SortClusters(cl, by)
		return cl[0].Template
	}
	if first(SortSeverity) != "a: once" || first(SortCount) != "a: many <NUM>" || first(SortTime) != "a: many <NUM>" {
		t.Errorf("severity=%q count=%q time=%q", first(SortSeverity), first(SortCount), first(SortTime))
	}
	cl := append([]Cluster(nil), res.Clusters...)
	SortClusters(cl, SortSeverity)
	if cl[1].Template != "a: twice <NUM>" {
		t.Errorf("severity order: %+v", cl)
	}
}

func TestRenderSingleRawAndTruncation(t *testing.T) {
	lines := []string{"Dec  6 14:00:00 h sshd[1]: error: lonely failure from 1.2.3.4"}
	out := Render(Group(ParseLines(lines, Options{}), DefaultGroup()), RenderOptions{})
	if !strings.Contains(out, "1 line → 1 template, 1 err") || !strings.Contains(out, "E Dec  6 14:00:00 h sshd[1]: error: lonely failure from 1.2.3.4") {
		t.Errorf("single record must print raw:\n%s", out)
	}
	long := "Dec  6 14:00:00 h app[1]: " + strings.Repeat("word ", 200)
	out = Render(Group(ParseLines([]string{long}, Options{}), DefaultGroup()), RenderOptions{MaxLine: 80})
	for _, l := range strings.Split(out, "\n") {
		if len([]rune(l)) > 84 {
			t.Errorf("line not truncated (%d runes)", len([]rune(l)))
		}
	}
}

func TestRenderBudgetAndMaxTemplates(t *testing.T) {
	res := Group(ParseLines(newGen(7).sshdNoise(400), Options{}), GroupOptions{}) // unmerged: many templates
	full := Render(res, RenderOptions{MaxTemplates: 1000})
	capped := Render(res, RenderOptions{MaxTemplates: 3})
	if !strings.Contains(capped, "… ") || !strings.Contains(capped, "more templates (") {
		t.Errorf("no remainder line:\n%s", capped)
	}
	if got := strings.Count(capped, "\n"); got != 4 { // header + 3 + remainder - 1
		t.Errorf("capped lines = %d\n%s", got, capped)
	}
	budget := Render(res, RenderOptions{MaxTemplates: 1000, BudgetTokens: 200})
	if estimate(budget) > 260 || len(budget) >= len(full) {
		t.Errorf("budget not applied: %d tokens (full %d)", estimate(budget), estimate(full))
	}
	if !strings.Contains(budget, "more templates (") {
		t.Errorf("budget output lacks remainder:\n%s", budget)
	}
}

func TestRenderHeaderForms(t *testing.T) {
	res := Group(ParseLines([]string{"Dec  6 14:00:00 h a[1]: x", "Dec  6 14:30:00 h a[1]: x"}, Options{}), DefaultGroup())
	if h := Header(res); h != "2 lines → 1 template (12-06 14:00–14:30)" {
		t.Errorf("header %q", h)
	}
	g := DefaultGroup()
	g.MinLevel = LevelError
	res = Group(ParseLines([]string{"2026-12-06 14:00:00 INFO a: x", "2026-12-06 14:00:01 ERROR a: y"}, Options{}), g)
	if h := Header(res); !strings.Contains(h, "1 below level filter") {
		t.Errorf("header %q", h)
	}
}
