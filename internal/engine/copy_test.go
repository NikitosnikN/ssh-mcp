package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func localDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

var mcp = core.Caller{Client: core.ClientMCP}

func TestCopyUploadDownloadRelativeToCwd(t *testing.T) {
	e := newEnv(t, nil, sshtest.WithSFTP())
	ctx := ctxT(t)
	root, local := e.srv.Root(), localDir(t)
	if err := os.Mkdir(filepath.Join(root, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.run(core.RunRequest{Cmds: cmds("cd " + filepath.Join(root, "app"))})
	writeFile(t, filepath.Join(local, "conf.yml"), "a: 1\n")

	resp, err := e.eng.Copy(ctx, core.Caller{}, core.CopyRequest{Action: "upload", Local: filepath.Join(local, "conf.yml"), Remote: "."})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, resp.Text, "uploaded "+filepath.Join(local, "conf.yml")+" → test:"+filepath.Join(root, "app", "conf.yml"), "1 file", "5B")
	if b, _ := os.ReadFile(filepath.Join(root, "app", "conf.yml")); string(b) != "a: 1\n" {
		t.Fatalf("remote content %q", b)
	}

	resp, err = e.eng.Copy(ctx, core.Caller{}, core.CopyRequest{Action: "download", Local: local + "/", Remote: "conf.yml"})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, resp.Text, "downloaded test:")
	resp, err = e.eng.Copy(ctx, core.Caller{}, core.CopyRequest{Action: "download", Local: filepath.Join(local, "tree"), Remote: root, Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, resp.Text, "2 dirs")
	if b, _ := os.ReadFile(filepath.Join(local, "tree", "app", "conf.yml")); string(b) != "a: 1\n" {
		t.Fatalf("downloaded tree content %q", b)
	}
}

func TestCopyModeAndGuard(t *testing.T) {
	e := newEnv(t, nil, sshtest.WithSFTP())
	ctx := ctxT(t)
	root, local := e.srv.Root(), localDir(t)
	src := filepath.Join(local, "f")
	writeFile(t, src, "x")

	// The guard sees every remote path as a read.
	_, err := e.eng.Copy(ctx, core.Caller{}, core.CopyRequest{Action: "upload", Local: src, Remote: filepath.Join(root, "hardstop")})
	wantErrCode(t, err, core.ErrForbidden)
	if _, serr := os.Stat(filepath.Join(root, "hardstop")); serr == nil {
		t.Fatal("denied upload wrote the file")
	}
	contains(t, strings.Join(e.guard.calls, "\n"), "standard:cat -- '"+filepath.Join(root, "hardstop")+"'")

	ro := core.Caller{MaxMode: core.ModeReadonly}
	_, err = e.eng.Copy(ctx, ro, core.CopyRequest{Action: "upload", Local: src, Remote: root})
	wantErrCode(t, err, core.ErrForbidden)
	writeFile(t, filepath.Join(root, "r.txt"), "remote")
	if _, err := e.eng.Copy(ctx, ro, core.CopyRequest{Action: "download", Local: local, Remote: filepath.Join(root, "r.txt")}); err != nil {
		t.Fatalf("download in readonly: %v", err)
	}

	for _, bad := range []core.CopyRequest{
		{Action: "move", Local: src, Remote: root},
		{Action: "upload", Local: "rel/path", Remote: root},
		{Action: "upload", Local: src},
		{Action: "upload", Remote: root},
	} {
		_, err := e.eng.Copy(ctx, core.Caller{}, bad)
		wantErrCode(t, err, core.ErrBadRequest)
	}
}

func TestCopyLocalRestrictionsForAgents(t *testing.T) {
	allowed := localDir(t)
	outside := localDir(t)
	e := newEnv(t, func(c *config.Config) {
		c.Transfer.LocalRoots = []string{allowed}
		c.Transfer.DenyLocal = []string{"*.secret"}
	}, sshtest.WithSFTP())
	ctx := ctxT(t)
	root := e.srv.Root()
	writeFile(t, filepath.Join(allowed, "ok.txt"), "ok")
	writeFile(t, filepath.Join(outside, "x.txt"), "x")
	writeFile(t, filepath.Join(allowed, "proj", ".ssh", "id_ed25519"), "KEY")
	writeFile(t, filepath.Join(allowed, "proj", "main.go"), "package main")
	writeFile(t, filepath.Join(allowed, "db.secret"), "pw")
	if err := os.Symlink(filepath.Join(outside, "x.txt"), filepath.Join(allowed, "escape")); err != nil {
		t.Fatal(err)
	}

	up := func(c core.Caller, local string, rec bool) error {
		_, err := e.eng.Copy(ctx, c, core.CopyRequest{Action: "upload", Local: local, Remote: root + "/", Recursive: rec})
		return err
	}
	if err := up(mcp, filepath.Join(allowed, "ok.txt"), false); err != nil {
		t.Fatalf("allowed upload: %v", err)
	}
	for name, p := range map[string]string{
		"outside root": filepath.Join(outside, "x.txt"),
		"symlink out":  filepath.Join(allowed, "escape"),
		"deny_local":   filepath.Join(allowed, "db.secret"),
	} {
		err := up(mcp, p, false)
		wantErrCode(t, err, core.ErrForbidden)
		t.Logf("%s: %v", name, err)
	}
	// One sensitive file inside a tree blocks the whole copy.
	err := up(mcp, filepath.Join(allowed, "proj"), true)
	wantErrCode(t, err, core.ErrForbidden)
	contains(t, err.Error(), "sensitive path")
	if _, serr := os.Stat(filepath.Join(root, "proj")); serr == nil {
		t.Fatal("denied tree was partly copied")
	}
	// Token holders are restricted too; the local operator is not.
	wantErrCode(t, up(core.Caller{Namespace: "tok"}, filepath.Join(outside, "x.txt"), false), core.ErrForbidden)
	if err := up(core.Caller{Client: core.ClientCLI}, filepath.Join(outside, "x.txt"), false); err != nil {
		t.Fatalf("operator upload: %v", err)
	}

	// Downloads may not create files outside the roots either.
	writeFile(t, filepath.Join(root, "r.txt"), "r")
	_, err = e.eng.Copy(ctx, mcp, core.CopyRequest{Action: "download", Local: filepath.Join(outside, "r.txt"), Remote: filepath.Join(root, "r.txt")})
	wantErrCode(t, err, core.ErrForbidden)
	_, err = e.eng.Copy(ctx, mcp, core.CopyRequest{Action: "download", Local: filepath.Join(allowed, "new", "dir") + "/", Remote: filepath.Join(root, "r.txt")})
	wantErrCode(t, err, core.ErrNotFound)
}

func TestLocalDenyPatterns(t *testing.T) {
	home, _ := os.UserHomeDir()
	e := &Engine{cfg: config.Default()}
	e.cfg.Path = "/opt/ssh-mcp/config.yaml"
	e.cfg.Hosts = map[string]config.Host{"h": {Identity: "/keys/deploy"}}
	for p, deny := range map[string]bool{
		filepath.Join(home, ".ssh"):                      true,
		filepath.Join(home, ".ssh", "config"):            true,
		filepath.Join(home, "src", "x", ".ssh", "k"):     true,
		filepath.Join(home, ".bashrc"):                   true,
		filepath.Join(home, ".config", "ssh-mcp", "tok"): true,
		"/srv/backup/id_ed25519":                         true,
		"/opt/ssh-mcp/config.yaml":                       true,
		"/keys/deploy":                                   true,
		filepath.Join(home, ".bashrc.bak"):               false,
		filepath.Join(home, "src", "app", "main.go"):     false,
		filepath.Join(home, ".sshx"):                     false,
		"/tmp/report.txt":                                false,
	} {
		_, got := e.deniedLocal(p)
		if got != deny {
			t.Errorf("deniedLocal(%s) = %v, want %v", p, got, deny)
		}
	}
}

func TestCopyText(t *testing.T) {
	// Plurals and the skipped list.
	if got := countOf(3, "entry"); got != "3 entries" {
		t.Fatal(got)
	}
	if got := countOf(1, "dir"); got != "1 dir" {
		t.Fatal(got)
	}
}
