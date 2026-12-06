package output

import (
	"fmt"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// CheckExpect evaluates assertions against a finished command. It returns
// ok=true when e is nil or every set condition holds; otherwise why describes
// the first violated one. A nil Exit means "no exit code check": a command that
// exited non-zero passes unless Exit is set.
//
// jq is evaluated over stdout (one JSON document or JSON Lines); the
// assertion holds when it produces at least one result and every result is
// truthy (not null/false).
func CheckExpect(e *core.Expect, exit int, stdout []byte) (ok bool, why string) {
	if e == nil {
		return true, ""
	}
	if e.Exit != nil && *e.Exit != exit {
		return false, fmt.Sprintf("exit %d, want %d", exit, *e.Exit)
	}
	if e.Contains != "" && !strings.Contains(string(stdout), e.Contains) {
		return false, fmt.Sprintf("stdout does not contain %q", e.Contains)
	}
	if e.NotContains != "" && strings.Contains(string(stdout), e.NotContains) {
		return false, fmt.Sprintf("stdout contains %q", e.NotContains)
	}
	if e.JQ != "" {
		vals, err := RunJQ(stdout, e.JQ)
		if err != nil {
			return false, err.Error()
		}
		if len(vals) == 0 {
			return false, fmt.Sprintf("jq %q produced no result", e.JQ)
		}
		for _, v := range vals {
			if !truthy(v) {
				return false, fmt.Sprintf("jq %q is not true", e.JQ)
			}
		}
	}
	return true, ""
}

// SplitBudget distributes a token budget over commands. sizes are the shaped
// output sizes in bytes; the result holds a byte limit per command. Outputs
// that fit into an equal share keep their full size, and what they leave
// unused is shared among the larger ones (progressive filling). The sum of
// the limits never exceeds budgetTokens × 3.5 bytes. budgetTokens <= 0 means
// no budget: limits equal sizes. Every command gets at least minBudgetBytes
// when it has that much output, so no command is cut to nothing.
func SplitBudget(budgetTokens int, sizes []int) []int {
	out := make([]int, len(sizes))
	if budgetTokens <= 0 {
		copy(out, sizes)
		return out
	}
	total := budgetTokens * 7 / 2
	remaining := total
	pending := make([]int, 0, len(sizes))
	for i, s := range sizes {
		if s > 0 {
			pending = append(pending, i)
		}
	}
	for len(pending) > 0 {
		share := remaining / len(pending)
		next := pending[:0:0]
		changed := false
		for _, i := range pending {
			if sizes[i] <= share {
				out[i] = sizes[i]
				remaining -= sizes[i]
				changed = true
			} else {
				next = append(next, i)
			}
		}
		pending = next
		if !changed {
			for _, i := range pending {
				out[i] = max(share, min(sizes[i], minBudgetBytes))
			}
			break
		}
	}
	return out
}

// minBudgetBytes is the floor for a single command's limit.
const minBudgetBytes = 64
