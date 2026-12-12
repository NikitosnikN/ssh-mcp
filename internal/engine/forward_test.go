package engine

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/forward"
	"github.com/NikitosnikN/ssh-mcp/internal/sshtest"
)

// echoAddr starts a line echo server on 127.0.0.1 (reachable from the
// emulated host, which runs on this machine).
func echoAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				_, _ = io.WriteString(c, "echo:"+line)
			}()
		}
	}()
	return l.Addr().String()
}

func say(t *testing.T, addr, msg string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, msg+"\n")
	line, _ := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line)
}

func (e *env) fwd(c core.Caller, req core.ForwardRequest) *core.Response {
	e.t.Helper()
	resp, err := e.eng.Forward(ctxT(e.t), c, req)
	if err != nil {
		e.t.Fatalf("Forward(%+v): %v", req, err)
	}
	return resp
}

func waitState(t *testing.T, e *env, id string, cond func(forward.Info) bool) forward.Info {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, in := range e.eng.fwd.List("") {
			if in.ID == id && cond(in) {
				return in
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("forward %s: condition not reached: %+v", id, e.eng.fwd.List(""))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestForwardLocalLifecycle(t *testing.T) {
	e := newEnv(t, nil, sshtest.WithPortForward())
	target := echoAddr(t)

	// The default local port (the target's) is taken by the echo server
	// itself, so a free one is chosen.
	resp := e.fwd(core.Caller{}, core.ForwardRequest{Action: "open", Remote: target})
	in := resp.Data.(forward.Info)
	if in.State != forward.StateUp || in.Bind == target || !strings.HasPrefix(in.Bind, "127.0.0.1:") {
		t.Fatalf("info = %+v", in)
	}
	contains(t, resp.Text, "f1 test L "+in.Bind+" → "+target+" up", "connect: "+in.Bind, "target ok")
	if got := say(t, in.Bind, "one"); got != "echo:one" {
		t.Fatalf("got %q", got)
	}

	e.srv.DropConnections()
	waitState(t, e, in.ID, func(i forward.Info) bool { return i.Reconnects == 1 && i.State == forward.StateUp })
	if got := say(t, in.Bind, "two"); got != "echo:two" {
		t.Fatalf("after reconnect got %q", got)
	}

	waitState(t, e, in.ID, func(i forward.Info) bool { return i.Active == 0 })
	list := e.fwd(core.Caller{}, core.ForwardRequest{Action: "list"})
	contains(t, list.Text, "f1 test L", "reconnects 1", "conns 0 (2 total)")
	if other := e.fwd(core.Caller{Namespace: "x"}, core.ForwardRequest{Action: "list"}); other.Text != "no forwards" {
		t.Fatalf("foreign namespace sees: %s", other.Text)
	}
	_, err := e.eng.Forward(ctxT(t), core.Caller{Namespace: "x"}, core.ForwardRequest{Action: "close", ID: in.ID})
	wantErrCode(t, err, core.ErrNotFound)

	closed := e.fwd(core.Caller{}, core.ForwardRequest{Action: "close", ID: in.ID})
	contains(t, closed.Text, "closed")
	if _, err := net.DialTimeout("tcp", in.Bind, time.Second); err == nil {
		t.Fatal("closed forward still listens")
	}
}

func TestForwardReverse(t *testing.T) {
	e := newEnv(t, nil, sshtest.WithPortForward())
	target := echoAddr(t)
	resp := e.fwd(core.Caller{Client: core.ClientCLI}, core.ForwardRequest{Action: "open", Reverse: true, Remote: "127.0.0.1:0", Local: target})
	in := resp.Data.(forward.Info)
	if in.Kind != forward.Remote || strings.HasSuffix(in.Bind, ":0") {
		t.Fatalf("info = %+v", in)
	}
	contains(t, resp.Text, "R "+in.Bind+" → local "+target, "on test connect to "+in.Bind)
	if got := say(t, in.Bind, "rev"); got != "echo:rev" {
		t.Fatalf("got %q", got)
	}
	e.srv.DropConnections()
	waitState(t, e, in.ID, func(i forward.Info) bool { return i.Reconnects == 1 && i.State == forward.StateUp })
	if got := say(t, in.Bind, "rev2"); got != "echo:rev2" {
		t.Fatalf("after reconnect got %q", got)
	}
}

func TestForwardPolicy(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		ro := c.Hosts["test"]
		ro.MaxMode = core.ModeReadonly
		c.Hosts["ro"] = ro
	}, sshtest.WithPortForward())
	ctx := ctxT(t)
	cases := []struct {
		c    core.Caller
		req  core.ForwardRequest
		code string
	}{
		{core.Caller{}, core.ForwardRequest{Action: "open", Host: "ro", Remote: "80"}, core.ErrForbidden},
		{core.Caller{MaxMode: core.ModeReadonly}, core.ForwardRequest{Action: "open", Host: "test", Remote: "80"}, core.ErrForbidden},
		{mcp, core.ForwardRequest{Action: "open", Host: "test", Reverse: true, Remote: "80", Local: "3000"}, core.ErrForbidden},
		{mcp, core.ForwardRequest{Action: "open", Host: "test", Remote: "80", Local: "0.0.0.0:8080"}, core.ErrForbidden},
		{core.Caller{}, core.ForwardRequest{Action: "open", Host: "test"}, core.ErrBadRequest},
		{core.Caller{}, core.ForwardRequest{Action: "open", Host: "test", Remote: "x:y"}, core.ErrBadRequest},
		{core.Caller{}, core.ForwardRequest{Action: "open", Host: "test", Reverse: true, Remote: "80"}, core.ErrBadRequest},
		{core.Caller{}, core.ForwardRequest{Action: "open", Name: "nope"}, core.ErrNotFound},
		{core.Caller{}, core.ForwardRequest{Action: "close"}, core.ErrBadRequest},
		{core.Caller{}, core.ForwardRequest{Action: "bogus"}, core.ErrBadRequest},
		{core.Caller{Hosts: []string{"ro"}}, core.ForwardRequest{Action: "open", Host: "test", Remote: "80"}, core.ErrForbidden},
	}
	for _, tc := range cases {
		_, err := e.eng.Forward(ctx, tc.c, tc.req)
		if ce, ok := err.(*core.Error); !ok || ce.Code != tc.code {
			t.Errorf("%+v %+v: err = %v, want %s", tc.c, tc.req, err, tc.code)
		}
	}
	if n := len(e.eng.fwd.List("")); n != 0 {
		t.Fatalf("%d forwards left", n)
	}
}

func TestForwardPresetsAndHostRemoval(t *testing.T) {
	target := echoAddr(t)
	e := newEnv(t, func(c *config.Config) {
		c.Forwards = map[string]config.ForwardPreset{
			"echo": {Host: "test", Remote: target, Local: "127.0.0.1:0", Autostart: true},
			"off":  {Host: "test", Remote: "1"},
		}
	}, sshtest.WithPortForward())
	if errs := e.eng.StartForwards(ctxT(t)); len(errs) != 0 {
		t.Fatal(errs)
	}
	list := e.eng.fwd.List("")
	if len(list) != 1 || list[0].Name != "echo" {
		t.Fatalf("autostart: %+v", list)
	}
	if got := say(t, list[0].Bind, "p"); got != "echo:p" {
		t.Fatalf("got %q", got)
	}
	again := e.fwd(core.Caller{}, core.ForwardRequest{Action: "open", Name: "echo"})
	contains(t, again.Text, "already open: f1 echo test")

	e.eng.dropHost("test")
	if n := len(e.eng.fwd.List("")); n != 0 {
		t.Fatalf("forwards of a removed host must close (%d left)", n)
	}
}

func TestForwardUnreachableHostFailsFast(t *testing.T) {
	e := newEnv(t, nil, sshtest.WithPortForward())
	e.srv.RefuseConnections(true)
	_, err := e.eng.Forward(ctxT(t), core.Caller{}, core.ForwardRequest{Action: "open", Remote: "80", Local: "127.0.0.1:0"})
	wantErrCode(t, err, core.ErrBadRequest)
	if n := len(e.eng.fwd.List("")); n != 0 {
		t.Fatal("failed forward kept")
	}
}

func TestLoopback(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:1": true, "localhost:1": true, "[::1]:1": true,
		"0.0.0.0:1": false, "10.0.0.1:1": false, "bad": false} {
		if loopback(addr) != want {
			t.Errorf("loopback(%s) != %v", addr, want)
		}
	}
}
