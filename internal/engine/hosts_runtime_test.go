package engine

import (
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

// Hosts added to the config after the engine started are usable at once and
// become unknown again once removed.
func TestRuntimeHostSetAndRemove(t *testing.T) {
	e := newEnv(t, nil)
	srv2 := sshtest.New(t)
	ctx, c := ctxT(t), core.Caller{}

	_, err := e.eng.Session(ctx, c, core.SessionRequest{Action: "open", Host: "dyn"})
	wantErrCode(t, err, core.ErrNotFound)

	if err := e.cfg.SetHost("dyn", srv2.ConfigHost()); err != nil {
		t.Fatal(err)
	}
	resp, err := e.eng.Session(ctx, c, core.SessionRequest{Action: "open", Host: "dyn"})
	if err != nil || resp.IsError {
		t.Fatalf("open on new host: %v %v", resp, err)
	}
	resp = e.run(core.RunRequest{Host: "dyn", Cmds: cmds("echo dynamic-host")})
	contains(t, resp.Text, "dynamic-host")
	if srv2.ExecCount() == 0 {
		t.Error("command did not reach the new server")
	}
	hosts, _ := e.eng.Session(ctx, c, core.SessionRequest{Action: "hosts"})
	contains(t, hosts.Text, "dyn ", "test ")

	if !e.cfg.RemoveHost("dyn") {
		t.Fatal("RemoveHost reported missing")
	}
	_, err = e.eng.Session(ctx, c, core.SessionRequest{Action: "open", Host: "dyn"})
	wantErrCode(t, err, core.ErrNotFound)
	_, err = e.eng.Run(ctx, c, core.RunRequest{Host: "dyn", Cmds: cmds("echo x")})
	wantErrCode(t, err, core.ErrNotFound)
	hosts, _ = e.eng.Session(ctx, c, core.SessionRequest{Action: "hosts"})
	if strings.Contains(hosts.Text, "dyn ") {
		t.Errorf("removed host still listed:\n%s", hosts.Text)
	}
}
