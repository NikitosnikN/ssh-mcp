package policy

import (
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func TestExtraAllow(t *testing.T) {
	c, err := New(config.Policy{ExtraAllow: []config.AllowRule{
		{Cmd: "myctl"},
		{Cmd: "/usr/local/bin/appctl", Sub: []string{"status", "list"}, Deny: []string{"--force"}},
		{Cmd: "pinger", Require: []string{"-c"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ro := Options{Mode: core.ModeReadonly}
	cases := []struct {
		cmd  string
		want Verdict
	}{
		{"myctl anything --goes", Allow},
		{"myctl x | head", Allow},
		{"appctl status", Allow},
		{"appctl -v list foo", Allow},
		{"appctl restart", Deny},
		{"appctl status --force", Deny},
		{"appctl", Deny},
		{"pinger -c 3 host", Allow},
		{"pinger host", Deny},
		{"unknownctl", Deny},
		{"sudo -n myctl x", Allow},
		{"myctl x > out", Deny},
		{"/usr/bin/myctl x", Allow},
	}
	for _, tc := range cases {
		if d := c.Check(tc.cmd, ro); d.Verdict != tc.want {
			t.Errorf("%q: got %v (%s %s), want %v", tc.cmd, d.Verdict, d.Rule, d.Reason, tc.want)
		}
	}
	if d := c.Check("myctl a", Options{Mode: core.ModeStandard}); d.Verdict != Allow {
		t.Errorf("standard: %+v", d)
	}
	found := false
	for _, k := range c.Categories() {
		found = found || k == "extra"
	}
	if !found || c.Show("extra") == "" {
		t.Error("extra category missing")
	}
}

func TestExtraAllowErrors(t *testing.T) {
	for _, r := range []config.AllowRule{{Cmd: ""}, {Cmd: "two words"}} {
		if _, err := New(config.Policy{ExtraAllow: []config.AllowRule{r}}); err == nil {
			t.Errorf("%+v: expected error", r)
		}
	}
}

func TestExtraOverridesBuiltin(t *testing.T) {
	c, err := New(config.Policy{ExtraAllow: []config.AllowRule{{Cmd: "cat", Deny: []string{"/var/secret"}}}})
	if err != nil {
		t.Fatal(err)
	}
	ro := Options{Mode: core.ModeReadonly}
	if d := c.Check("cat /var/secret/x", ro); d.Verdict != Deny {
		t.Errorf("deny prefix: %+v", d)
	}
	if d := c.Check("cat /var/log/x", ro); d.Verdict != Allow {
		t.Errorf("allow: %+v", d)
	}
}

func FuzzCheck(f *testing.F) {
	for _, s := range []string{
		"ls", "cat x > y", "sudo cat x", "echo $(rm x)", "sed -i s/a/b/ f", "awk 'BEGIN{system(\"x\")}'",
		"find . -exec rm {} \\;", "for i in 1 2; do echo $i; done", "f() { ls; }", "timeout 5 xargs -n1 cat",
		"env A=1 ls | wc -l &", "cat <<EOF\nx\nEOF", "$(", "'", "\x00", "${a:=b}", "((1+1))", "sed -n 's/a/b/w x'",
		"sed 'y/abc/def/;a\\\ntext'", "tar -tf x", "[[ -f x ]] && ls", "case x in *) ls;; esac",
	} {
		f.Add(s)
	}
	c := newChecker(f)
	f.Fuzz(func(t *testing.T, cmd string) {
		for _, o := range []Options{
			{Mode: core.ModeReadonly}, {Mode: core.ModeReadonly, Sandbox: true},
			{Mode: core.ModeStandard}, {Mode: core.ModeFull},
		} {
			d := c.Check(cmd, o)
			if d.Verdict == Deny && d.Reason == "" {
				t.Fatalf("deny without reason: %q %+v", cmd, o)
			}
		}
		c.CheckPath(cmd, false, Options{Mode: core.ModeReadonly})
	})
}
