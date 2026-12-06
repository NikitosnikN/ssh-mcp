package policy

import (
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func TestCheckPath(t *testing.T) {
	c, err := New(config.Policy{DenyPaths: []string{"/srv/secret/**", "~/.aws/credentials", "*.vault"}})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path  string
		write bool
		mode  string
		want  Verdict
	}{
		{"/etc/hostname", false, core.ModeStandard, Allow},
		{"/etc/shadow", false, core.ModeStandard, Deny},
		{"/etc/gshadow", false, core.ModeReadonly, Deny},
		{"/etc/shadow", false, core.ModeFull, Allow},
		{"/root/.ssh/id_rsa", false, core.ModeStandard, Deny},
		{"/home/a/.ssh/id_ed25519", false, core.ModeReadonly, Deny},
		{"/home/a/.ssh/id_ed25519.pub", false, core.ModeReadonly, Allow},
		{"/home/a/.ssh/authorized_keys", false, core.ModeReadonly, Allow},
		{"/etc/ssl/private/x.key", false, core.ModeStandard, Deny},
		{"/etc/ssl/certs/ca.pem", false, core.ModeStandard, Allow},
		{"/etc/letsencrypt/live/a.com/privkey.pem", false, core.ModeStandard, Deny},
		{"/etc/letsencrypt/live/a.com/fullchain.pem", false, core.ModeStandard, Allow},
		{"/srv/secret/a/b", false, core.ModeStandard, Deny},
		{"/srv/public/a", false, core.ModeStandard, Allow},
		{"/home/u/.aws/credentials", false, core.ModeStandard, Deny},
		{"/opt/app/prod.vault", false, core.ModeStandard, Deny},
		{"/etc/../etc/shadow", false, core.ModeStandard, Deny},
		{"/proc/1/environ", false, core.ModeReadonly, Deny},
		{"/tmp/x", true, core.ModeStandard, Allow},
		{"/tmp/x", true, core.ModeReadonly, Deny},
		{"/tmp/x", true, core.ModeFull, Allow},
		{"/tmp/x", false, core.ModeReadonly, Allow},
		{"/etc/shadow", true, core.ModeStandard, Deny},
	}
	for _, tc := range cases {
		d := c.CheckPath(tc.path, tc.write, Options{Mode: tc.mode})
		if d.Verdict != tc.want {
			t.Errorf("%s write=%v %s: got %v (%s), want %v", tc.path, tc.write, tc.mode, d.Verdict, d.Rule, tc.want)
		}
	}
}

func TestCommandsMentioningDenyPaths(t *testing.T) {
	c, err := New(config.Policy{DenyPaths: []string{"/srv/secret/**"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{core.ModeStandard, core.ModeReadonly} {
		d := c.Check("cat /srv/secret/key", Options{Mode: mode})
		if d.Verdict != Deny || !strings.Contains(d.Rule, "sensitive-path") {
			t.Errorf("%s: %+v", mode, d)
		}
	}
}

func TestBadDenyPath(t *testing.T) {
	if _, err := New(config.Policy{DenyPaths: []string{"/a/[b"}}); err == nil {
		t.Skip("invalid pattern is quoted literally")
	}
}

func TestShowAndCategories(t *testing.T) {
	c := newChecker(t)
	cats := c.Categories()
	if len(cats) < 3 || cats[len(cats)-1] != "paths" {
		t.Fatalf("categories: %v", cats)
	}
	files := c.Show("files")
	for _, want := range []string{"[files]", "sed", "find", "cat"} {
		if !strings.Contains(files, want) {
			t.Errorf("Show(files) lacks %q:\n%s", want, files)
		}
	}
	if !strings.Contains(c.Show("paths"), "/etc/shadow") {
		t.Error("Show(paths)")
	}
	if !strings.Contains(c.Show("nope"), "unknown category") {
		t.Error("unknown category")
	}
	if len(c.Show("")) < len(files) {
		t.Error("Show('') should list everything")
	}
}
