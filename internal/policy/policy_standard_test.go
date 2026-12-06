package policy

import (
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func TestStandardAndFull(t *testing.T) {
	c := newChecker(t)
	cases := []struct {
		mode string
		cmd  string
		want Verdict
	}{
		{"", "rm -rf /tmp/x", Allow},
		{core.ModeStandard, "apt-get install -y nginx", Allow},
		{core.ModeStandard, "echo a >> /tmp/x", Allow},
		{core.ModeStandard, "echo a > /etc/hosts", Confirm},
		{core.ModeStandard, "sed -i s/a/b/ f", Allow},
		{core.ModeStandard, "systemctl restart nginx", Allow},
		{core.ModeStandard, "docker compose up -d", Allow},
		{core.ModeStandard, "nohup ./run.sh &", Allow},
		{core.ModeStandard, "sudo systemctl restart x", Allow},
		{core.ModeStandard, "f() { ls; }; f", Allow},
		{core.ModeStandard, "ls -la | grep foo", Allow},
		{core.ModeStandard, "echo 'unterminated", Allow}, // the remote shell reports it
		{core.ModeStandard, "cat /etc/shadow", Deny},
		{core.ModeStandard, "cat /etc/gshadow", Deny},
		{core.ModeStandard, "cat /root/.ssh/id_rsa", Deny},
		{core.ModeStandard, "cat ~/.ssh/id_ed25519", Deny},
		{core.ModeStandard, "cat /home/bob/.ssh/id_rsa", Deny},
		{core.ModeStandard, "cp /etc/shadow /tmp/x", Deny},
		{core.ModeStandard, "cat /etc/ssl/private/site.key", Deny},
		{core.ModeStandard, "cat /etc//shadow", Deny},
		{core.ModeStandard, "cat /etc/../etc/shadow", Deny},
		{core.ModeStandard, "cat '/etc/shadow'", Deny},
		{core.ModeStandard, "cat /etc/sha*", Deny},
		{core.ModeStandard, "tail --file=/etc/shadow", Deny},
		{core.ModeStandard, "echo $(cat /etc/shadow)", Deny},
		{core.ModeStandard, "cat /etc/passwd", Allow},
		{core.ModeStandard, "cat ~/.ssh/id_rsa.pub", Allow},
		{core.ModeStandard, "cat ~/.ssh/known_hosts", Allow},
		{core.ModeStandard, "echo /etc/shadowing", Allow},
		{core.ModeFull, "rm -rf /", Allow},
		{core.ModeFull, "cat /etc/shadow", Allow},
		{core.ModeFull, "echo 'unterminated", Deny},
		{"bogus", "rm x", Deny}, // unknown mode fails closed to readonly
		{core.ModeReadonly, "cat /etc/shadow", Deny},
		{core.ModeReadonly, "cat /root/.ssh/id_rsa", Deny},
		{core.ModeReadonly, "grep x /etc/ssl/private/a.pem", Deny},
		{core.ModeReadonly, "cat /etc/passwd", Allow},
	}
	for _, tc := range cases {
		d := c.Check(tc.cmd, Options{Mode: tc.mode})
		if d.Verdict != tc.want {
			t.Errorf("[%s] %q: got %v (%s: %s), want %v", tc.mode, tc.cmd, d.Verdict, d.Rule, d.Reason, tc.want)
		}
	}
}

func TestSudoRewrite(t *testing.T) {
	c := newChecker(t)
	ro := Options{Mode: core.ModeReadonly}
	cases := []struct{ in, want string }{
		{"sudo cat /var/log/syslog", "sudo -n cat /var/log/syslog"},
		{"sudo -n cat x", "sudo -n cat x"},
		{"ls | sudo wc -l", "ls | sudo -n wc -l"},
		{"sudo ls; sudo -n pwd; sudo stat x", "sudo -n ls; sudo -n pwd; sudo -n stat x"},
		{"echo $(sudo cat x)", "echo $(sudo -n cat x)"},
		{"timeout 5 sudo ls", "timeout 5 sudo -n ls"},
		{"ls", "ls"},
	}
	for _, tc := range cases {
		d := c.Check(tc.in, ro)
		if d.Verdict != Allow || d.Cmd != tc.want {
			t.Errorf("%q: got %v %q, want %q", tc.in, d.Verdict, d.Cmd, tc.want)
		}
	}
}

func TestCheckBatchAndStrings(t *testing.T) {
	c := newChecker(t)
	ds := c.CheckBatch([]string{"ls", "rm x", "cat /etc/shadow"}, Options{Mode: core.ModeReadonly})
	if len(ds) != 3 || ds[0].Verdict != Allow || ds[1].Verdict != Deny || ds[2].Verdict != Deny {
		t.Fatalf("unexpected batch: %+v", ds)
	}
	if Allow.String() != "allow" || Deny.String() != "deny" || Confirm.String() != "confirm" {
		t.Fatal("verdict strings")
	}
	if ds[0].String() != "allow" || ds[1].String() == "" {
		t.Fatal("decision strings")
	}
}
