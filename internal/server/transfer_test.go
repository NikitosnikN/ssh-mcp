package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func (f *fakeEngine) Copy(_ context.Context, c core.Caller, r core.CopyRequest) (*core.Response, error) {
	return f.do(c, r, "cp")
}

func (f *fakeEngine) Forward(_ context.Context, c core.Caller, r core.ForwardRequest) (*core.Response, error) {
	return f.do(c, r, "forward")
}

func TestRESTCopyAndForward(t *testing.T) {
	eng := &fakeEngine{}
	_, ts := newTestServer(t, eng, nil)

	code, out, _ := do(t, http.MethodPost, ts.URL+"/api/v1/cp", "", `{"action":"download","host":"prod","local":"/tmp/x","remote":"/var/log/","recursive":true}`)
	if code != 200 {
		t.Fatalf("cp: code=%d body=%s", code, out)
	}
	if _, last := eng.snapshot(); last != (core.CopyRequest{Action: "download", Host: "prod", Local: "/tmp/x", Remote: "/var/log/", Recursive: true}) {
		t.Fatalf("cp request = %+v", last)
	}

	code, out, _ = do(t, http.MethodPost, ts.URL+"/api/v1/forward", "", `{"action":"open","host":"prod","remote":"5432","local":"15432","reverse":true,"name":"pg"}`)
	if code != 200 {
		t.Fatalf("forward: code=%d body=%s", code, out)
	}
	c, last := eng.snapshot()
	if last != (core.ForwardRequest{Action: "open", Host: "prod", Remote: "5432", Local: "15432", Reverse: true, Name: "pg"}) || c.Client != core.ClientCLI {
		t.Fatalf("forward request = %+v (caller %+v)", last, c)
	}

	eng.err = core.Errf(core.ErrNotFound, "forward f9 not found")
	if code, out, _ = do(t, http.MethodPost, ts.URL+"/api/v1/forward", "", `{"action":"close","id":"f9"}`); code != 404 {
		t.Fatalf("not found: code=%d body=%s", code, out)
	}
}
