package engine

import "github.com/NikitosnikN/ssh-mcp/internal/core"

// Verdict is the outcome of a guard check.
type Verdict int

const (
	// Allow lets the command run.
	Allow Verdict = iota
	// Deny blocks the command.
	Deny
	// Confirm blocks the command until the caller confirms it (standard mode).
	Confirm
)

func (v Verdict) String() string {
	switch v {
	case Allow:
		return "allow"
	case Deny:
		return "deny"
	case Confirm:
		return "confirm"
	}
	return "unknown"
}

// GuardDecision is the result of Guard.Check.
type GuardDecision struct {
	Verdict    Verdict
	Reason     string
	Suggestion string
	Cmd        string // the offending (sub)command, when known
	Rule       string // short rule id, e.g. "no-inplace"
}

// Guard decides whether a command may run in a mode. The policy package
// provides the real implementation through an adapter; the engine only
// depends on this interface.
type Guard interface {
	// Check classifies cmd for mode (standard | readonly | full). sandbox
	// reports that a kernel sandbox (bwrap) protects the readonly run.
	Check(cmd string, mode string, sandbox bool) GuardDecision
	// Show describes the rules of a category ("" = overview).
	Show(category string) string
}

// defaultGuard is used when no Guard was configured: it fails closed in
// readonly mode.
type defaultGuard struct{}

func (defaultGuard) Check(cmd, mode string, _ bool) GuardDecision {
	if mode == core.ModeReadonly {
		return GuardDecision{Verdict: Deny, Reason: "policy unavailable", Cmd: cmd, Rule: "no-policy"}
	}
	return GuardDecision{Verdict: Allow}
}

func (defaultGuard) Show(string) string { return "policy unavailable" }
