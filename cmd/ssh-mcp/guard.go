package main

import (
	"github.com/NikitosnikN/ssh-mcp/internal/engine"
	"github.com/NikitosnikN/ssh-mcp/internal/policy"
)

// policyGuard adapts the policy checker to the engine's Guard interface.
type policyGuard struct{ c *policy.Checker }

func (g policyGuard) Check(cmd, mode string, sandbox bool) engine.GuardDecision {
	d := g.c.Check(cmd, policy.Options{Mode: mode, Sandbox: sandbox})
	v := engine.Allow
	switch d.Verdict {
	case policy.Deny:
		v = engine.Deny
	case policy.Confirm:
		v = engine.Confirm
	}
	return engine.GuardDecision{Verdict: v, Reason: d.Reason, Suggestion: d.Suggestion, Cmd: d.Cmd, Rule: d.Rule}
}

func (g policyGuard) Show(category string) string { return g.c.Show(category) }
