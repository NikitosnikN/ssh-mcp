package logpat

import (
	"sort"
	"strconv"
	"strings"
)

// Cluster is a group of records that share a template.
type Cluster struct {
	Template string   `json:"template"`         // masked message, variable tokens as <…>
	Level    Level    `json:"level"`            // highest level seen
	Count    int      `json:"count"`            // records
	Lines    int      `json:"lines"`            // raw lines including continuations
	Source   string   `json:"source,omitempty"` // program, when uniform
	First    string   `json:"first,omitempty"`  // first time seen: "HH:MM" or "MM-DD HH:MM"
	Last     string   `json:"last,omitempty"`   // last time seen
	Example  string   `json:"example"`          // one raw line (redacted)
	Msg      string   `json:"msg,omitempty"`    // first record's message without the prefix
	Cont     []string `json:"cont,omitempty"`   // continuation lines of the example record
	Order    int      `json:"order"`            // index of the first record, for appearance order

	firstDate, lastDate string
	firstClock, lastClk string
}

// GroupOptions tunes grouping.
type GroupOptions struct {
	// Merge folds templates that differ in a single token into one with <*>.
	// Enabled by default through DefaultGroup.
	Merge bool
	// MinLevel drops records below the level before grouping (LevelUnknown
	// keeps everything; unknown-level lines count as info).
	MinLevel Level
}

// DefaultGroup groups with token-level merging and no level filter.
func DefaultGroup() GroupOptions { return GroupOptions{Merge: true} }

// Result is the outcome of grouping a batch of records.
type Result struct {
	Clusters []Cluster      `json:"clusters"`
	Lines    int            `json:"lines"`              // raw lines considered (after the level filter)
	Records  int            `json:"records"`            // records considered
	Dropped  int            `json:"dropped,omitempty"`  // records removed by MinLevel
	ByLevel  map[string]int `json:"by_level,omitempty"` // records per level name
	First    string         `json:"first,omitempty"`
	Last     string         `json:"last,omitempty"`
}

// Group clusters records by template.
func Group(recs []Record, o GroupOptions) Result {
	res := Result{ByLevel: map[string]int{}}
	idx := map[string]int{}
	var cl []Cluster
	for i := range recs {
		r := &recs[i]
		if o.MinLevel > LevelUnknown && !r.Level.AtLeast(o.MinLevel) {
			res.Dropped++
			continue
		}
		res.Records++
		res.Lines += r.Lines
		res.ByLevel[r.Level.String()]++
		sig := r.Sig()
		j, ok := idx[sig]
		if !ok {
			j = len(cl)
			idx[sig] = j
			cl = append(cl, Cluster{
				Template: sig, Level: r.Level, Source: r.Source, Example: r.Raw, Msg: r.Msg,
				Cont: r.Cont, Order: i,
			})
		}
		c := &cl[j]
		c.Count++
		c.Lines += r.Lines
		if r.Level > c.Level {
			c.Level = r.Level
		}
		if c.Source != r.Source {
			c.Source = ""
		}
		c.seen(r)
	}
	if o.Merge {
		cl = mergeTemplates(cl)
	}
	for i := range cl {
		cl[i].finish()
	}
	res.Clusters = cl
	if len(cl) > 0 {
		res.First, res.Last = spanOf(cl)
	}
	return res
}

func (c *Cluster) seen(r *Record) {
	if r.Clock == "" {
		return
	}
	if c.firstClock == "" || less(r.Date, r.Clock, c.firstDate, c.firstClock) {
		c.firstDate, c.firstClock = r.Date, r.Clock
	}
	if c.lastClk == "" || less(c.lastDate, c.lastClk, r.Date, r.Clock) {
		c.lastDate, c.lastClk = r.Date, r.Clock
	}
}

func less(d1, c1, d2, c2 string) bool {
	if d1 != d2 {
		return d1 < d2
	}
	return c1 < c2
}

// finish formats the time span once all records are seen.
func (c *Cluster) finish() {
	c.First = stamp(c.firstDate, c.firstClock)
	c.Last = stamp(c.lastDate, c.lastClk)
}

func stamp(date, clock string) string {
	if clock == "" {
		return ""
	}
	if date == "" {
		return clock
	}
	return date + " " + clock
}

func spanOf(cl []Cluster) (first, last string) {
	var fd, fc, ld, lc string
	for i := range cl {
		c := &cl[i]
		if c.firstClock != "" && (fc == "" || less(c.firstDate, c.firstClock, fd, fc)) {
			fd, fc = c.firstDate, c.firstClock
		}
		if c.lastClk != "" && (lc == "" || less(ld, lc, c.lastDate, c.lastClk)) {
			ld, lc = c.lastDate, c.lastClk
		}
	}
	return stamp(fd, fc), stamp(ld, lc)
}

// maxMergeScan bounds the merge work on pathological input (many thousands
// of distinct templates are left unmerged).
const maxMergeScan = 3000

// minWildPos is the first token position that may become a wildcard: the
// leading tokens are usually the verb ("Started" vs "Stopped").
const minWildPos = 1

// mergeTemplates folds clusters of the same source and token count whose
// templates differ in a few tokens into one template with <*> at those
// positions (a small Drain: similarity threshold instead of a parse tree).
// The tolerated number of wildcards grows with the line length. Access-log
// templates (already generalized) and traceback templates are not merged.
func mergeTemplates(cl []Cluster) []Cluster {
	// Passes repeat until stable: wildcards created by one pass make
	// previously different templates identical in the next.
	for pass := 0; pass < 4; pass++ {
		n := len(cl)
		cl = mergePass(cl)
		if len(cl) == n {
			break
		}
	}
	return cl
}

func mergePass(cl []Cluster) []Cluster {
	if len(cl) < 2 || len(cl) > maxMergeScan {
		return cl
	}
	type group struct {
		toks  []string
		at    int // index into out
		level Level
	}
	byShape := map[string][]*group{}
	var groups []*group
	out := make([]Cluster, 0, len(cl))
	order := make([]int, len(cl))
	for i := range order {
		order[i] = i
	}
	// Frequent templates seed the groups.
	sort.SliceStable(order, func(a, b int) bool { return cl[order[a]].Count > cl[order[b]].Count })
	for _, i := range order {
		c := cl[i]
		toks := strings.Split(c.Template, " ")
		if c.Source == "access" || len(toks) < 4 || strings.Contains(c.Template, " ⏎ ") {
			out = append(out, c)
			continue
		}
		shape := c.Source + "\x00" + strconv.Itoa(len(toks)) + "\x00" + toks[0]
		var hit *group
		for _, g := range byShape[shape] {
			if g.level == c.Level && mergeable(g.toks, toks) {
				hit = g
				break
			}
		}
		if hit == nil {
			g := &group{toks: toks, at: len(out), level: c.Level}
			groups = append(groups, g)
			byShape[shape] = append(byShape[shape], g)
			out = append(out, c)
			continue
		}
		for k := range toks {
			if hit.toks[k] != toks[k] {
				hit.toks[k] = PhAny
			}
		}
		absorb(&out[hit.at], &c)
	}
	for _, g := range groups {
		out[g.at].Template = strings.Join(g.toks, " ")
	}
	return out
}

// mergeable reports whether template tokens b can join the group template a:
// only tokens from minWildPos on may differ, and the group may hold at most
// limit wildcards in total.
func mergeable(a, b []string) bool {
	wild, diff := 0, 0
	for k := range a {
		if a[k] == PhAny {
			wild++
			continue
		}
		if a[k] != b[k] {
			if k < minWildPos {
				return false
			}
			diff++
		}
	}
	limit := 1
	switch n := len(a); {
	case n >= 16:
		limit = 3
	case n >= 8:
		limit = 2
	}
	return wild+diff <= limit
}

// absorb adds src to dst.
func absorb(dst, src *Cluster) {
	dst.Count += src.Count
	dst.Lines += src.Lines
	if src.Level > dst.Level {
		dst.Level = src.Level
	}
	if dst.Source != src.Source {
		dst.Source = ""
	}
	if src.Order < dst.Order {
		dst.Order = src.Order
	}
	if src.firstClock != "" && (dst.firstClock == "" || less(src.firstDate, src.firstClock, dst.firstDate, dst.firstClock)) {
		dst.firstDate, dst.firstClock = src.firstDate, src.firstClock
	}
	if src.lastClk != "" && (dst.lastClk == "" || less(dst.lastDate, dst.lastClk, src.lastDate, src.lastClk)) {
		dst.lastDate, dst.lastClk = src.lastDate, src.lastClk
	}
}

// SortClusters orders clusters: "severity" (highest level first, then count),
// "count" (most frequent first) or "time" (first appearance).
func SortClusters(cl []Cluster, by string) {
	sort.SliceStable(cl, func(i, j int) bool {
		a, b := &cl[i], &cl[j]
		switch by {
		case "time", "order":
			return a.Order < b.Order
		case "count":
			if a.Count != b.Count {
				return a.Count > b.Count
			}
		default:
			if a.Level != b.Level {
				return a.Level > b.Level
			}
			if a.Count != b.Count {
				return a.Count > b.Count
			}
		}
		return a.Order < b.Order
	})
}
