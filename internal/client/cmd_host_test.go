package client

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// runHostCLI is runCLI with a controllable terminal and password reader.
func runHostCLI(t *testing.T, f *fakeAPI, term bool, read func() (string, error), stdin string, args ...string) (result, string) {
	t.Helper()
	var out, errb bytes.Buffer
	c := &CLI{
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb,
		Getenv:       func(k string) string { return map[string]string{"SSH_MCP_URL": f.URL}[k] },
		IsTerminal:   func() bool { return term },
		ReadPassword: read,
	}
	code := c.Run(context.Background(), args)
	return result{code, out.String(), errb.String()}, errb.String()
}

func TestHostAddMapsToRequest(t *testing.T) {
	f := newFakeAPI(t, nil)
	res, _ := runHostCLI(t, f, false, nil, "",
		"host", "add", "prod", "root@1.2.3.4:2222", "--user", "deploy", "--port", "2200", "--identity", "~/.ssh/k",
		"--password-ref", "env:PW", "--passphrase-ref", "file:/p", "--proxy-jump", "bastion", "--ssh-config", "p",
		"--known-hosts", "/kh", "--mode", "readonly", "--max-mode", "standard", "--trust", "--replace", "--temporary")
	if res.code != 0 || res.out != "host done\n" {
		t.Fatalf("code=%d out=%q err=%q", res.code, res.out, res.err)
	}
	r := f.last(t)
	if r.endpoint != "host" {
		t.Fatalf("endpoint %s", r.endpoint)
	}
	want := map[string]any{
		"action": "add", "alias": "prod", "address": "root@1.2.3.4:2222", "user": "deploy", "port": float64(2200),
		"identity": "~/.ssh/k", "password": "env:PW", "passphrase": "file:/p", "proxy_jump": "bastion",
		"ssh_config": "p", "known_hosts": "/kh", "mode": "readonly", "max_mode": "standard",
		"trust": true, "replace": true, "temporary": true,
	}
	if len(r.body) != len(want) {
		t.Errorf("body = %v", r.body)
	}
	for k, v := range want {
		if r.body[k] != v {
			t.Errorf("body[%s] = %v, want %v", k, r.body[k], v)
		}
	}
}

func TestHostAddPromptsForPassword(t *testing.T) {
	f := newFakeAPI(t, nil)
	calls := 0
	read := func() (string, error) {
		calls++
		return []string{"pw1", "pp1"}[calls-1], nil
	}
	res, _ := runHostCLI(t, f, true, read, "", "host", "add", "prod", "root@1.2.3.4", "--password", "--passphrase")
	if res.code != 0 {
		t.Fatalf("code=%d err=%q", res.code, res.err)
	}
	if !strings.Contains(res.err, "password for root@1.2.3.4: ") || !strings.Contains(res.err, "passphrase for root@1.2.3.4: ") {
		t.Errorf("prompts missing: %q", res.err)
	}
	if strings.Contains(res.out, "pw1") || strings.Contains(res.err, "pw1") {
		t.Error("secret echoed")
	}
	r := f.last(t)
	if r.body["password_value"] != "pw1" || r.body["passphrase_value"] != "pp1" {
		t.Errorf("body = %v", r.body)
	}
	if _, ok := r.body["password"]; ok {
		t.Errorf("password ref set: %v", r.body)
	}
}

func TestHostAddReadsSecretsFromPipedStdin(t *testing.T) {
	f := newFakeAPI(t, nil)
	res, _ := runHostCLI(t, f, false, nil, "s3cret\nkeypass\nrest", "host", "add", "h", "1.2.3.4", "--password", "--passphrase")
	if res.code != 0 {
		t.Fatalf("code=%d err=%q", res.code, res.err)
	}
	if strings.Contains(res.err, "password for") {
		t.Errorf("prompt shown on a pipe: %q", res.err)
	}
	r := f.last(t)
	if r.body["password_value"] != "s3cret" || r.body["passphrase_value"] != "keypass" {
		t.Errorf("body = %v", r.body)
	}

	// Empty stdin is an error and nothing is sent.
	f2 := newFakeAPI(t, nil)
	res, _ = runHostCLI(t, f2, false, nil, "", "host", "add", "h", "1.2.3.4", "--password")
	if res.code != ExitUsage || len(f2.reqs) != 0 {
		t.Errorf("code=%d reqs=%d err=%q", res.code, len(f2.reqs), res.err)
	}
}

func TestHostAddUsageErrors(t *testing.T) {
	f := newFakeAPI(t, nil)
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"password exclusive", []string{"host", "add", "h", "a", "--password", "--password-ref", "env:X"}, "--password and --password-ref are mutually exclusive"},
		{"passphrase exclusive", []string{"host", "add", "h", "a", "--passphrase", "--passphrase-ref", "env:X"}, "--passphrase and --passphrase-ref are mutually exclusive"},
		{"no alias", []string{"host", "add"}, "add wants"},
		{"no address", []string{"host", "add", "h"}, "needs an address or --ssh-config"},
		{"too many", []string{"host", "add", "h", "a", "b"}, "add wants"},
		{"no action", []string{"host"}, "want add|rm|list"},
		{"unknown action", []string{"host", "frob"}, "unknown action"},
		{"rm arity", []string{"host", "rm"}, "rm wants exactly one"},
		{"list arg", []string{"host", "list", "x"}, "list takes no arguments"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, _ := runHostCLI(t, f, false, nil, "", tc.args...)
			if res.code != ExitUsage || !strings.Contains(res.err, tc.want) {
				t.Errorf("code=%d err=%q, want usage error containing %q", res.code, res.err, tc.want)
			}
		})
	}
	if len(f.reqs) != 0 {
		t.Errorf("%d requests sent despite usage errors", len(f.reqs))
	}
}

func TestHostAddSSHConfigOnly(t *testing.T) {
	f := newFakeAPI(t, nil)
	res, _ := runHostCLI(t, f, false, nil, "", "host", "add", "p", "--ssh-config", "prod")
	if res.code != 0 {
		t.Fatalf("code=%d err=%q", res.code, res.err)
	}
	if r := f.last(t); r.body["ssh_config"] != "prod" || r.body["address"] != nil {
		t.Errorf("body = %v", r.body)
	}
}

func TestHostRmAndList(t *testing.T) {
	f := newFakeAPI(t, nil)
	res, _ := runHostCLI(t, f, false, nil, "", "host", "rm", "prod", "--keep-secrets", "--temporary")
	if res.code != 0 {
		t.Fatalf("code=%d err=%q", res.code, res.err)
	}
	r := f.last(t)
	if r.endpoint != "host" || r.body["action"] != "rm" || r.body["alias"] != "prod" ||
		r.body["keep_secrets"] != true || r.body["temporary"] != true {
		t.Errorf("rm request %+v", r)
	}

	res, _ = runHostCLI(t, f, false, nil, "", "host", "list")
	if res.code != 0 {
		t.Fatalf("list: code=%d err=%q", res.code, res.err)
	}
	if r := f.last(t); r.endpoint != "session" || r.body["action"] != "hosts" {
		t.Errorf("list request %+v", r)
	}
	// The classic command keeps working.
	runHostCLI(t, f, false, nil, "", "hosts")
	if r := f.last(t); r.endpoint != "session" || r.body["action"] != "hosts" {
		t.Errorf("hosts request %+v", r)
	}
}

func TestHostServerErrorExitsOne(t *testing.T) {
	f := newFakeAPI(t, func(string, map[string]any, int) (int, any) {
		return 400, map[string]any{"error": core.Error{Code: core.ErrBadRequest, Msg: "host prod exists (use replace)"}}
	})
	res, _ := runHostCLI(t, f, false, nil, "", "host", "add", "prod", "1.2.3.4")
	if res.code != ExitFail || !strings.Contains(res.err, "host prod exists (use replace)") {
		t.Errorf("code=%d err=%q", res.code, res.err)
	}
}

func TestPromptLabel(t *testing.T) {
	tests := []struct {
		req  core.HostRequest
		want string
	}{
		{core.HostRequest{Alias: "a", Address: "root@1.2.3.4"}, "root@1.2.3.4"},
		{core.HostRequest{Alias: "a", Address: "1.2.3.4", User: "bob"}, "bob@1.2.3.4"},
		{core.HostRequest{Alias: "a", Address: "x@h", User: "bob"}, "bob@h"},
		{core.HostRequest{Alias: "a", SSHConfig: "p"}, "a"},
	}
	for _, tc := range tests {
		if got := promptLabel(tc.req); got != tc.want {
			t.Errorf("promptLabel(%+v) = %q, want %q", tc.req, got, tc.want)
		}
	}
}
