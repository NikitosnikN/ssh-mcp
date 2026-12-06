package main

import (
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/engine"
	"github.com/NikitosnikN/ssh-mcp/internal/policy"
)

func TestPolicyGuard(t *testing.T) {
	c, err := policy.New(config.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	g := policyGuard{c}
	cases := []struct {
		cmd, mode string
		want      engine.Verdict
	}{
		{"cat /etc/hostname", core.ModeReadonly, engine.Allow},
		{"rm -rf /tmp/x", core.ModeReadonly, engine.Deny},
		{"touch /tmp/x", core.ModeStandard, engine.Allow},
		{"cat /etc/shadow", core.ModeStandard, engine.Deny},
		{"cat /etc/shadow", core.ModeFull, engine.Allow},
	}
	for _, tc := range cases {
		d := g.Check(tc.cmd, tc.mode, false)
		if d.Verdict != tc.want {
			t.Errorf("%s %q: got %v (%s), want %v", tc.mode, tc.cmd, d.Verdict, d.Reason, tc.want)
		}
		if d.Verdict == engine.Deny && (d.Reason == "" || d.Rule == "") {
			t.Errorf("%q: deny without reason/rule", tc.cmd)
		}
	}
	if g.Show("") == "" {
		t.Error("empty Show")
	}
}
