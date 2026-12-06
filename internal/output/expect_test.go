package output

import (
	"reflect"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func ip(i int) *int { return &i }

func TestCheckExpect(t *testing.T) {
	tests := []struct {
		name    string
		e       *core.Expect
		exit    int
		out     string
		ok      bool
		whyPart string
	}{
		{"nil", nil, 5, "x", true, ""},
		{"empty", &core.Expect{}, 5, "x", true, ""},
		{"exit ok", &core.Expect{Exit: ip(0)}, 0, "", true, ""},
		{"exit bad", &core.Expect{Exit: ip(0)}, 2, "", false, "exit 2, want 0"},
		{"exit nonzero wanted", &core.Expect{Exit: ip(1)}, 1, "", true, ""},
		{"contains ok", &core.Expect{Contains: "active"}, 0, "active (running)", true, ""},
		{"contains bad", &core.Expect{Contains: "active"}, 0, "inactive-ish", true, ""}, // substring semantics
		{"contains missing", &core.Expect{Contains: "active"}, 0, "failed", false, `does not contain "active"`},
		{"not_contains ok", &core.Expect{NotContains: "error"}, 0, "all fine", true, ""},
		{"not_contains bad", &core.Expect{NotContains: "error"}, 0, "an error here", false, `contains "error"`},
		{"jq true", &core.Expect{JQ: ".ready == true"}, 0, `{"ready":true}`, true, ""},
		{"jq false", &core.Expect{JQ: ".ready == true"}, 0, `{"ready":false}`, false, "is not true"},
		{"jq null", &core.Expect{JQ: ".missing"}, 0, `{}`, false, "is not true"},
		{"jq value truthy", &core.Expect{JQ: ".n"}, 0, `{"n":0}`, true, ""}, // 0 is truthy in jq
		{"jq no result", &core.Expect{JQ: "empty"}, 0, `{}`, false, "no result"},
		{"jq all results", &core.Expect{JQ: ".[] | .ok"}, 0, `[{"ok":true},{"ok":false}]`, false, "is not true"},
		{"jq jsonl", &core.Expect{JQ: ".ok"}, 0, "{\"ok\":true}\n{\"ok\":true}\n", true, ""},
		{"jq bad json", &core.Expect{JQ: ".a"}, 0, "plain text", false, "not valid JSON"},
		{"jq bad expr", &core.Expect{JQ: ".["}, 0, "{}", false, "jq:"},
		{"first failure reported", &core.Expect{Exit: ip(0), Contains: "zzz"}, 1, "", false, "exit 1"},
		{"all", &core.Expect{Exit: ip(0), Contains: "ok", NotContains: "bad", JQ: ".a"}, 0, `{"a":1,"s":"ok"}`, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, why := CheckExpect(tt.e, tt.exit, []byte(tt.out))
			if ok != tt.ok || !strings.Contains(why, tt.whyPart) || (ok && why != "") {
				t.Errorf("ok=%v why=%q, want ok=%v why~%q", ok, why, tt.ok, tt.whyPart)
			}
		})
	}
}

func TestSplitBudget(t *testing.T) {
	tests := []struct {
		name   string
		tokens int
		sizes  []int
		want   []int
	}{
		{"no budget", 0, []int{10, 2000, 5}, []int{10, 2000, 5}},
		{"all fit", 1000, []int{100, 200, 300}, []int{100, 200, 300}},         // 3500 bytes available
		{"one large", 100, []int{50, 10000, 50}, []int{50, 250, 50}},          // 350 bytes: smalls keep size
		{"equal large", 100, []int{5000, 5000}, []int{175, 175}},              // split evenly
		{"mixed", 200, []int{100, 2000, 3000}, []int{100, 300, 300}},          // 700 total
		{"zero sizes", 100, []int{0, 400, 0}, []int{0, 350, 0}},               // empty stays empty
		{"tiny budget floors", 1, []int{1000, 1000, 1000}, []int{64, 64, 64}}, // 3 bytes -> floor
		{"empty", 100, nil, []int{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SplitBudget(tt.tokens, tt.sizes)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
			if tt.tokens > 0 && len(tt.sizes) > 0 && tt.name != "tiny budget floors" {
				sum := 0
				for _, g := range got {
					sum += g
				}
				if sum > tt.tokens*7/2 {
					t.Errorf("sum %d exceeds budget %d", sum, tt.tokens*7/2)
				}
			}
		})
	}
}
