package client

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCpMapsToRequest(t *testing.T) {
	wd, _ := os.Getwd()
	tests := []struct {
		args []string
		want map[string]any
	}{
		{[]string{"cp", "./dist.tgz", "prod:/tmp/"},
			map[string]any{"action": "upload", "host": "prod", "local": filepath.Join(wd, "dist.tgz"), "remote": "/tmp/"}},
		{[]string{"cp", "-r", "prod:/etc/nginx", "backup/"},
			map[string]any{"action": "download", "host": "prod", "remote": "/etc/nginx", "local": filepath.Join(wd, "backup") + "/", "recursive": true}},
		{[]string{"cp", "/abs/a:b", "prod:"},
			map[string]any{"action": "upload", "host": "prod", "local": "/abs/a:b", "remote": "."}},
		{[]string{"cp", "-s", "s3", ":logs/app.log", "~/x"},
			map[string]any{"action": "download", "session": "s3", "remote": "logs/app.log", "local": "~/x"}},
	}
	for _, tc := range tests {
		f := newFakeAPI(t, nil)
		r := runCLI(t, f, nil, "", tc.args...)
		if r.code != 0 {
			t.Fatalf("%v: code %d, stderr %s", tc.args, r.code, r.err)
		}
		got := f.last(t)
		if got.endpoint != "cp" || !reflect.DeepEqual(got.body, tc.want) {
			t.Errorf("%v:\n got %s %v\nwant %v", tc.args, got.endpoint, got.body, tc.want)
		}
	}
}

func TestCpUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"cp", "a"},
		{"cp", "a", "b"},
		{"cp", "p:a", "q:b"},
		{"cp", "a", ":b"},
	} {
		r := runCLI(t, newFakeAPI(t, nil), nil, "", args...)
		if r.code != ExitUsage {
			t.Errorf("%v: code %d, want %d (stderr %s)", args, r.code, ExitUsage, r.err)
		}
	}
}

func TestForwardMapsToRequest(t *testing.T) {
	tests := []struct {
		args []string
		want map[string]any
	}{
		{[]string{"forward", "prod", "5432"}, map[string]any{"action": "open", "host": "prod", "remote": "5432"}},
		{[]string{"fwd", "prod", "15432:5432"}, map[string]any{"action": "open", "host": "prod", "remote": "5432", "local": "15432"}},
		{[]string{"forward", "prod", "db:5432"}, map[string]any{"action": "open", "host": "prod", "remote": "db:5432"}},
		{[]string{"forward", "open", "prod", "15432:db:5432"}, map[string]any{"action": "open", "host": "prod", "remote": "db:5432", "local": "15432"}},
		{[]string{"forward", "prod", "0.0.0.0:15432:[fd00::5]:5432"}, map[string]any{"action": "open", "host": "prod", "remote": "[fd00::5]:5432", "local": "0.0.0.0:15432"}},
		{[]string{"forward", "prod", "-R", "8080"}, map[string]any{"action": "open", "host": "prod", "remote": "8080", "local": "8080", "reverse": true}},
		{[]string{"forward", "-R", "prod", "8080:10.0.0.7:3000"}, map[string]any{"action": "open", "host": "prod", "remote": "8080", "local": "10.0.0.7:3000", "reverse": true}},
		{[]string{"forward", "pg"}, map[string]any{"action": "open", "name": "pg"}},
		{[]string{"forward", "-s", "s2", "9000"}, map[string]any{"action": "open", "session": "s2", "remote": "9000"}},
		{[]string{"forward"}, map[string]any{"action": "list"}},
		{[]string{"forward", "ls", "prod"}, map[string]any{"action": "list", "host": "prod"}},
		{[]string{"forward", "close", "f3"}, map[string]any{"action": "close", "id": "f3"}},
		{[]string{"forward", "close", "all", "prod"}, map[string]any{"action": "close", "id": "all", "host": "prod"}},
	}
	for _, tc := range tests {
		f := newFakeAPI(t, nil)
		r := runCLI(t, f, nil, "", tc.args...)
		if r.code != 0 {
			t.Fatalf("%v: code %d, stderr %s", tc.args, r.code, r.err)
		}
		got := f.last(t)
		if got.endpoint != "forward" || !reflect.DeepEqual(got.body, tc.want) {
			t.Errorf("%v:\n got %s %v\nwant %v", tc.args, got.endpoint, got.body, tc.want)
		}
	}
}

func TestForwardUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"forward", "prod", "a:b:c:d:e"},
		{"forward", "prod", "15432::5432"},
		{"forward", "prod", "-R", "db:80"},
		{"forward", "prod", "-L", "-R", "80"},
		{"forward", "close"},
		{"forward", "prod", "1", "2"},
		{"forward", "prod", "[::1"},
	} {
		r := runCLI(t, newFakeAPI(t, nil), nil, "", args...)
		if r.code != ExitUsage {
			t.Errorf("%v: code %d, want %d (stderr %s)", args, r.code, ExitUsage, r.err)
		}
	}
}

func TestForwardHelpMentionsSpecs(t *testing.T) {
	r := runCLI(t, nil, nil, "", "forward", "--help")
	for _, s := range []string{"15432:db:5432", "-R", "reconnect"} {
		if !strings.Contains(r.out+r.err, s) {
			t.Errorf("help lacks %q", s)
		}
	}
}
