package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func TestRESTLogs(t *testing.T) {
	eng := &fakeEngine{}
	_, ts := newTestServer(t, eng, nil)
	body := `{"host":"prod","unit":"nginx","since":"1h","lines":300,"level":"warn","grep":"refused","since_last":true,"raw":false,"group":false,"max_templates":7,"budget_tokens":400,"sort":"count"}`
	code, out, hdr := do(t, http.MethodPost, ts.URL+"/api/v1/logs", "", body)
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("code=%d ct=%q body=%s", code, hdr.Get("Content-Type"), out)
	}
	var resp core.Response
	if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Text != "logs ok" {
		t.Fatalf("response %s (%v)", out, err)
	}
	c, last := eng.snapshot()
	r, ok := last.(core.LogsRequest)
	if !ok {
		t.Fatalf("engine got %T", last)
	}
	if c.Client != "cli" || r.Host != "prod" || r.Unit != "nginx" || r.Since != "1h" || r.Lines != 300 ||
		r.Level != "warn" || r.Grep != "refused" || !r.SinceLast || r.Group == nil || *r.Group ||
		r.MaxTemplates != 7 || r.BudgetTokens != 400 || r.Sort != "count" {
		t.Errorf("decoded request %+v (caller %+v)", r, c)
	}

	// Unknown fields are rejected like on every other endpoint.
	if code, out, _ = do(t, http.MethodPost, ts.URL+"/api/v1/logs", "", `{"unit":"x","bogus":1}`); code != 400 {
		t.Errorf("unknown field: code=%d body=%s", code, out)
	}
	// Engine validation errors map to 400.
	eng.err = core.Errf(core.ErrBadRequest, "set exactly one source")
	if code, out, _ = do(t, http.MethodPost, ts.URL+"/api/v1/logs", "", `{}`); code != 400 || !strings.Contains(out, "exactly one source") {
		t.Errorf("bad request: code=%d body=%s", code, out)
	}
}
