package logpat

import (
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	tests := []struct{ in, want string }{
		{"Connection reset by 203.0.113.7 port 51234", "Connection reset by <IP> port <NUM>"},
		{"from 203.0.113.7:51234 ok", "from <IP> ok"},
		{"net 10.0.0.0/8 blocked", "net <IP> blocked"},
		{"peer [2001:db8::1]:443 closed", "peer <IP> closed"},
		{"peer 2001:db8::ff closed", "peer <IP> closed"},
		{"std::vector failed", "std::vector failed"},
		{"id 123e4567-e89b-12d3-a456-426614174000 gone", "id <UUID> gone"},
		{"mac 00:1a:2b:3c:4d:5e down", "mac <MAC> down"},
		{"mail bob@example.com bounced", "mail <EMAIL> bounced"},
		{"took 12ms then 1.5s and 3 min", "took <DUR> then <DUR> and <NUM> min"},
		{"commit deadbeef12 merged", "commit <HEX> merged"},
		{"addr 0x7ffd1234 bad", "addr <HEX> bad"},
		{"at 14:02:11 done", "at <TS> done"},
		{"on 2026-12-06T14:02:11.123+01:00 done", "on <TS> done"},
		{"on Dec  6 14:02:11 done", "on <TS> done"},
		{"eth0 sda1 python3 stay", "eth0 sda1 python3 stay"},
		{"pid 4821 exit 1", "pid <NUM> exit <NUM>"},
		{"file /var/log/app/app.log kept", "file /var/log/app/app.log kept"},
		{"pool-7-thread-3 started", "pool-<NUM>-thread-<NUM> started"},
		{"no digits here", "no digits here"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := Mask(tt.in); got != tt.want {
			t.Errorf("Mask(%q)\n got  %q\n want %q", tt.in, got, tt.want)
		}
	}
}

func TestMaskLongQuoted(t *testing.T) {
	long := strings.Repeat("x", 60)
	got := Mask(`failed to parse "` + long + `" in config`)
	if got != `failed to parse "<STR>" in config` {
		t.Errorf("got %q", got)
	}
	if got := Mask(`failed "short one" here`); got != `failed "short one" here` {
		t.Errorf("short quoted changed: %q", got)
	}
}

func TestMaskLongToken(t *testing.T) {
	got := Mask("fingerprint SHA256:abcDEF123ghiJKL456mnoPQR789stu0 offered")
	if !strings.Contains(got, PhID) {
		t.Errorf("long token kept: %q", got)
	}
}

func TestMaskIdempotentAndProtect(t *testing.T) {
	in := "Connection reset by 203.0.113.7 port 51234 after 12ms id deadbeef99"
	once := Mask(in)
	if twice := Mask(once); twice != once {
		t.Errorf("not idempotent: %q -> %q", once, twice)
	}
	if got := Unprotect(Mask(Protect("200") + " ok")); got != "200 ok" {
		t.Errorf("protected literal: %q", got)
	}
}
