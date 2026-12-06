package output

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func TestDiff(t *testing.T) {
	tests := []struct {
		name, prev, cur, want string
	}{
		{"equal", "a\nb\n", "a\nb\n", "no changes"},
		{"both empty", "", "", "no changes"},
		{"trailing newline only", "a\nb\n", "a\nb", "no changes"},
		{"change in the middle", "a\nb\nc\nd\ne", "a\nb\nX\nd\ne",
			"@@ -2,3 +2,3 @@\n b\n-c\n+X\n d"},
		{"append", "a\nb", "a\nb\nc\nd",
			"@@ -2 +2,3 @@\n b\n+c\n+d"},
		{"delete first", "a\nb\nc", "b\nc", "@@ -1,2 +1 @@\n-a\n b"},
		{"all new", "", "x\ny", "@@ -0,0 +1,2 @@\n+x\n+y"},
		{"all removed", "x\ny", "", "@@ -1,2 +0,0 @@\n-x\n-y"},
		{"two hunks", "1\n2\n3\n4\n5\n6\n7\n8\n9", "1\nX\n3\n4\n5\n6\n7\nY\n9",
			"@@ -1,3 +1,3 @@\n 1\n-2\n+X\n 3\n@@ -7,3 +7,3 @@\n 7\n-8\n+Y\n 9"},
		{"merge close hunks", "1\n2\n3\n4\n5", "1\nX\n3\nY\n5",
			"@@ -1,5 +1,5 @@\n 1\n-2\n+X\n 3\n-4\n+Y\n 5"},
		{"insert and delete", "a\nb\nc\nd", "a\nc\nd\ne",
			"@@ -1,4 +1,4 @@\n a\n-b\n c\n d\n+e"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Diff(tt.prev, tt.cur)
			if got != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

// apply reconstructs cur from prev and a diff produced by Diff.
func applyDiff(t *testing.T, prev, diff string) string {
	t.Helper()
	a := splitDiffLines(prev)
	var out []string
	pos := 0
	var hunkA int
	for _, l := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(l, "@@"):
			var as, ac, bs, bc int
			rest := strings.TrimSuffix(strings.TrimPrefix(l, "@@ "), " @@")
			parts := strings.Fields(rest)
			as, ac = parseRangeStr(parts[0][1:])
			bs, bc = parseRangeStr(parts[1][1:])
			_, _ = bs, bc
			if ac == 0 {
				as++
			}
			hunkA = as - 1
			for pos < hunkA {
				out = append(out, a[pos])
				pos++
			}
		case strings.HasPrefix(l, "+"):
			out = append(out, l[1:])
		case strings.HasPrefix(l, "-"):
			pos++
		case strings.HasPrefix(l, " "):
			out = append(out, l[1:])
			pos++
		}
	}
	out = append(out, a[pos:]...)
	return strings.Join(out, "\n")
}

func parseRangeStr(s string) (start, cnt int) {
	if i := strings.IndexByte(s, ','); i >= 0 {
		fmt.Sscan(s[:i], &start)
		fmt.Sscan(s[i+1:], &cnt)
		return
	}
	fmt.Sscan(s, &start)
	return start, 1
}

func TestDiffRoundTripRandom(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for iter := 0; iter < 300; iter++ {
		var a, b []string
		for i := 0; i < r.Intn(30); i++ {
			a = append(a, fmt.Sprint(r.Intn(6)))
		}
		b = append(b, a...)
		for k := 0; k < r.Intn(6); k++ {
			switch r.Intn(3) {
			case 0:
				if len(b) > 0 {
					i := r.Intn(len(b))
					b = append(b[:i], b[i+1:]...)
				}
			case 1:
				i := r.Intn(len(b) + 1)
				b = append(b[:i], append([]string{"n" + fmt.Sprint(r.Intn(4))}, b[i:]...)...)
			default:
				if len(b) > 0 {
					b[r.Intn(len(b))] = "m"
				}
			}
		}
		prev, cur := strings.Join(a, "\n"), strings.Join(b, "\n")
		d := Diff(prev, cur)
		if prev == cur {
			if d != "no changes" {
				t.Fatalf("equal inputs: %q", d)
			}
			continue
		}
		if got := applyDiff(t, prev, d); got != cur {
			t.Fatalf("iter %d: roundtrip failed\nprev=%q\ncur=%q\ndiff:\n%s\ngot=%q", iter, prev, cur, d, got)
		}
	}
}

func TestDiffMinimal(t *testing.T) {
	// A single change in a long text must give a tiny diff.
	var a, b []string
	for i := 0; i < 5000; i++ {
		a = append(a, fmt.Sprintf("row %d", i))
	}
	b = append(b, a...)
	b[2500] = "changed"
	d := Diff(strings.Join(a, "\n"), strings.Join(b, "\n"))
	if n := strings.Count(d, "\n"); n != 4 {
		t.Errorf("diff has %d lines:\n%s", n+1, d)
	}
	// Completely different large inputs fall back without hanging.
	var c []string
	for i := 0; i < 5000; i++ {
		c = append(c, fmt.Sprintf("other %d", i))
	}
	if d := Diff(strings.Join(a, "\n"), strings.Join(c, "\n")); !strings.HasPrefix(d, "@@") {
		t.Errorf("fallback: %.40q", d)
	}
}
