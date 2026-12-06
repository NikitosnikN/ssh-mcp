package output

import (
	"fmt"
	"strings"
)

const diffContext = 1

type edit struct {
	op   byte // ' ', '-', '+'
	text string
}

// Diff returns a compact unified diff of prev against cur: no file headers,
// `@@ -a,b +c,d @@` hunks, one line of context. It returns "no changes" when
// both texts are equal.
func Diff(prev, cur string) string {
	if prev == cur {
		return "no changes"
	}
	a, b := splitDiffLines(prev), splitDiffLines(cur)
	// Trim the common prefix and suffix: the usual case for polling.
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	edits := make([]edit, 0, len(a)+len(b))
	for _, l := range a[:pre] {
		edits = append(edits, edit{' ', l})
	}
	edits = append(edits, diffMiddle(a[pre:len(a)-suf], b[pre:len(b)-suf])...)
	for _, l := range a[len(a)-suf:] {
		edits = append(edits, edit{' ', l})
	}
	out := renderHunks(edits)
	if out == "" {
		return "no changes" // only trailing-newline differences
	}
	return out
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// diffMiddle diffs two line slices with a Myers O(ND) shortest edit script.
// For very different inputs it degrades to delete-all + insert-all.
func diffMiddle(a, b []string) []edit {
	n, m := len(a), len(b)
	if n == 0 || m == 0 {
		return plainEdits(a, b)
	}
	const maxD = 1000
	limit := min(n+m, maxD)
	off := limit + 1
	v := make([]int, 2*limit+3)
	var trace [][]int
	found := -1
	for d := 0; d <= limit && found < 0; d++ {
		snap := make([]int, 2*d+3)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			} else {
				x = v[off+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				found = d
				break
			}
		}
		for k := -d; k <= d; k++ {
			snap[k+d+1] = v[off+k]
		}
		trace = append(trace, snap)
	}
	if found < 0 {
		return plainEdits(a, b)
	}
	// Backtrack through the per-round snapshots (trace[d] is the state after
	// round d, indexed by k+d+1).
	var rev []edit
	x, y := n, m
	for d := found; d > 0; d-- {
		snap := trace[d-1]
		get := func(k int) int { return snap[k+(d-1)+1] }
		k := x - y
		down := k == -d || (k != d && get(k-1) < get(k+1))
		pk := k - 1
		if down {
			pk = k + 1
		}
		px := get(pk)
		py := px - pk
		// Point right after the single edit; the rest up to (x, y) is a snake.
		mx, my := px+1, py
		if down {
			mx, my = px, py+1
		}
		for x > mx && y > my {
			x--
			y--
			rev = append(rev, edit{' ', a[x]})
		}
		if down {
			rev = append(rev, edit{'+', b[py]})
		} else {
			rev = append(rev, edit{'-', a[px]})
		}
		x, y = px, py
	}
	for x > 0 && y > 0 {
		x--
		y--
		rev = append(rev, edit{' ', a[x]})
	}
	out := make([]edit, len(rev))
	for i, e := range rev {
		out[len(rev)-1-i] = e
	}
	return out
}

func plainEdits(a, b []string) []edit {
	out := make([]edit, 0, len(a)+len(b))
	for _, l := range a {
		out = append(out, edit{'-', l})
	}
	for _, l := range b {
		out = append(out, edit{'+', l})
	}
	return out
}

// renderHunks groups edits into hunks with diffContext lines of context.
func renderHunks(edits []edit) string {
	var sb strings.Builder
	n := len(edits)
	aLine, bLine := make([]int, n+1), make([]int, n+1) // 1-based line numbers before edit i
	aLine[0], bLine[0] = 1, 1
	for i, e := range edits {
		aLine[i+1], bLine[i+1] = aLine[i], bLine[i]
		if e.op != '+' {
			aLine[i+1]++
		}
		if e.op != '-' {
			bLine[i+1]++
		}
	}
	for i := 0; i < n; {
		if edits[i].op == ' ' {
			i++
			continue
		}
		start := max(0, i-diffContext)
		end := i
		for {
			// extend over changes and short unchanged gaps
			for end < n && edits[end].op != ' ' {
				end++
			}
			gap := 0
			for end+gap < n && edits[end+gap].op == ' ' {
				gap++
			}
			if end+gap >= n || gap > 2*diffContext {
				end = min(n, end+diffContext)
				break
			}
			end += gap
		}
		var aCnt, bCnt int
		for _, e := range edits[start:end] {
			if e.op != '+' {
				aCnt++
			}
			if e.op != '-' {
				bCnt++
			}
		}
		aStart, bStart := aLine[start], bLine[start]
		if aCnt == 0 {
			aStart--
		}
		if bCnt == 0 {
			bStart--
		}
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		fmt.Fprintf(&sb, "@@ -%s +%s @@", rangeStr(aStart, aCnt), rangeStr(bStart, bCnt))
		for _, e := range edits[start:end] {
			sb.WriteByte('\n')
			sb.WriteByte(e.op)
			sb.WriteString(e.text)
		}
		i = end
	}
	return sb.String()
}

func rangeStr(start, cnt int) string {
	if cnt == 1 {
		return fmt.Sprint(start)
	}
	return fmt.Sprintf("%d,%d", start, cnt)
}
