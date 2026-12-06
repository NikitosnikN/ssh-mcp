package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

func fsReq(action, path string) core.FSRequest { return core.FSRequest{Action: action, Path: path} }

func TestFSReadWritePatch(t *testing.T) {
	e := newEnv(t, nil, sshtest.WithSFTP())
	ctx := ctxT(t)
	c := core.Caller{}
	root := e.srv.Root()

	w := fsReq("write", filepath.Join(root, "f.txt"))
	w.Content = "alpha\nbeta\ngamma\n"
	if _, err := e.eng.FS(ctx, c, w); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "f.txt")); string(b) != "alpha\nbeta\ngamma\n" {
		t.Fatalf("file content %q", b)
	}

	resp, err := e.eng.FS(ctx, c, fsReq("read", filepath.Join(root, "f.txt")))
	if err != nil {
		t.Fatal(err)
	}
	contains(t, resp.Text, "alpha", "beta", "gamma")

	p := fsReq("patch", filepath.Join(root, "f.txt"))
	p.Old, p.New = "beta", "BETA"
	if _, err = e.eng.FS(ctx, c, p); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "f.txt")); !strings.Contains(string(b), "BETA") {
		t.Errorf("patch not applied: %q", b)
	}

	ls, err := e.eng.FS(ctx, c, fsReq("ls", root))
	if err != nil {
		t.Fatal(err)
	}
	contains(t, ls.Text, "f.txt")
	st, err := e.eng.FS(ctx, c, core.FSRequest{Action: "stat", Paths: []string{filepath.Join(root, "f.txt"), filepath.Join(root, "nope")}})
	if err != nil {
		t.Fatal(err)
	}
	contains(t, st.Text, "f.txt", "not found")
}

func TestFSRelativeToSessionCwdAndTilde(t *testing.T) {
	e := newEnv(t, nil, sshtest.WithSFTP())
	ctx := ctxT(t)
	root := e.srv.Root()
	if err := os.MkdirAll(filepath.Join(root, "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "proj", "a.txt"), []byte("in-proj\n"), 0o644)
	e.run(core.RunRequest{Cmds: cmds("cd " + filepath.Join(root, "proj"))})
	resp, err := e.eng.FS(ctx, core.Caller{}, fsReq("read", "a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	contains(t, resp.Text, "in-proj")

	_ = os.WriteFile(filepath.Join(root, "home.txt"), []byte("in-home\n"), 0o644)
	resp, err = e.eng.FS(ctx, core.Caller{}, fsReq("read", "~/home.txt"))
	if err != nil {
		t.Skipf("home expansion unsupported by the sftp server: %v", err)
	}
	contains(t, resp.Text, "in-home")
}

func TestFSReadonlyForbidsWrites(t *testing.T) {
	e := newEnv(t, nil, sshtest.WithSFTP())
	e.eng.mgr.Default("test") // create s1
	if _, err := e.eng.Session(ctxT(t), core.Caller{}, core.SessionRequest{Action: "set", Session: "s1", Mode: core.ModeReadonly}); err != nil {
		t.Fatal(err)
	}
	root := e.srv.Root()
	for _, a := range []string{"write", "patch"} {
		r := fsReq(a, filepath.Join(root, "x.txt"))
		r.Content, r.Old, r.New = "x", "a", "b"
		_, err := e.eng.FS(ctxT(t), core.Caller{}, r)
		wantErrCode(t, err, core.ErrForbidden)
	}
	if _, err := os.Stat(filepath.Join(root, "x.txt")); err == nil {
		t.Error("file was created in readonly mode")
	}
	// Reads still work (guard allows them).
	_ = os.WriteFile(filepath.Join(root, "r.txt"), []byte("readable\n"), 0o644)
	resp, err := e.eng.FS(ctxT(t), core.Caller{}, fsReq("read", filepath.Join(root, "r.txt")))
	if err != nil {
		t.Fatal(err)
	}
	contains(t, resp.Text, "readable")
}

func TestFSReadCheckedByGuard(t *testing.T) {
	e := newEnv(t, nil, sshtest.WithSFTP())
	resp, err := e.eng.FS(ctxT(t), core.Caller{}, fsReq("read", "/etc/hardstop"))
	if err != nil {
		t.Fatal(err)
	}
	if !resp.IsError || !strings.Contains(resp.Text, "never") {
		t.Errorf("guard must block the read: %+v", resp)
	}
}

func TestFSBadRequests(t *testing.T) {
	e := newEnv(t, nil, sshtest.WithSFTP())
	for name, r := range map[string]core.FSRequest{
		"action":  {Action: "mv", Path: "/x"},
		"no path": {Action: "read"},
		"mode":    {Action: "write", Path: "/x", Mode: "rwx"},
	} {
		_, err := e.eng.FS(ctxT(t), core.Caller{}, r)
		if err == nil {
			t.Errorf("%s: want error", name)
			continue
		}
		wantErrCode(t, err, core.ErrBadRequest)
	}
}
