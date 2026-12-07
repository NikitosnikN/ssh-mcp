package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func (f *fakeEngine) Host(_ context.Context, c core.Caller, r core.HostRequest) (*core.Response, error) {
	return f.do(c, r, "host")
}

func TestRESTHost(t *testing.T) {
	eng := &fakeEngine{}
	_, ts := newTestServer(t, eng, nil)
	body := `{"action":"add","alias":"prod","address":"root@1.2.3.4:22","password":"env:PW","trust":true,"replace":true,"temporary":true,"password_value":"s3cret"}`
	code, out, _ := do(t, http.MethodPost, ts.URL+"/api/v1/host", "", body)
	if code != 200 {
		t.Fatalf("code=%d body=%s", code, out)
	}
	var resp core.Response
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Text != "host ok" {
		t.Fatalf("response %s (%v)", out, err)
	}
	c, last := eng.snapshot()
	r, ok := last.(core.HostRequest)
	if !ok {
		t.Fatalf("engine got %T", last)
	}
	if c.Client != core.ClientCLI || r.Action != "add" || r.Alias != "prod" || r.Address != "root@1.2.3.4:22" ||
		r.Password != "env:PW" || !r.Trust || !r.Replace || !r.Temporary || r.PasswordValue != "s3cret" {
		t.Errorf("decoded request %+v (caller %+v)", r, c)
	}

	if code, out, _ = do(t, http.MethodPost, ts.URL+"/api/v1/host", "", `{"bogus":1}`); code != 400 {
		t.Errorf("unknown field: code=%d body=%s", code, out)
	}
	eng.err = core.Errf(core.ErrForbidden, "host management by agents is disabled")
	if code, out, _ = do(t, http.MethodPost, ts.URL+"/api/v1/host", "", `{"action":"rm","alias":"x"}`); code != 403 || !strings.Contains(out, "disabled") {
		t.Errorf("forbidden: code=%d body=%s", code, out)
	}
}

// The MCP host tool is advertised only when agents.manage_hosts is on.
func TestMCPHostToolFollowsConfig(t *testing.T) {
	for _, on := range []bool{false, true} {
		_, ts := newTestServer(t, &fakeEngine{}, func(c *config.Config) { c.Agents.ManageHosts = on })
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil).Connect(ctx,
			&mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", DisableStandaloneSSE: true}, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		found := false
		for tl, err := range cs.Tools(ctx, nil) {
			if err != nil {
				t.Fatal(err)
			}
			found = found || tl.Name == "host"
		}
		_ = cs.Close()
		cancel()
		if found != on {
			t.Errorf("manage_hosts=%v: host tool listed = %v", on, found)
		}
	}
}
