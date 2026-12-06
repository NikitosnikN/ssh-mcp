package server

import (
	"context"
	"sync"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// fakeEngine answers every call with a canned response or error and records
// the last caller and request.
type fakeEngine struct {
	mu     sync.Mutex
	caller core.Caller
	last   any

	err  error
	resp *core.Response
}

var _ core.Engine = (*fakeEngine)(nil)

func (f *fakeEngine) do(c core.Caller, req any, name string) (*core.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.caller, f.last = c, req
	if f.err != nil {
		return nil, f.err
	}
	if f.resp != nil {
		return f.resp, nil
	}
	return &core.Response{Text: name + " ok", Data: map[string]any{"endpoint": name}}, nil
}

func (f *fakeEngine) Run(_ context.Context, c core.Caller, r core.RunRequest) (*core.Response, error) {
	return f.do(c, r, "run")
}
func (f *fakeEngine) Output(_ context.Context, c core.Caller, r core.OutputRequest) (*core.Response, error) {
	return f.do(c, r, "output")
}
func (f *fakeEngine) Job(_ context.Context, c core.Caller, r core.JobRequest) (*core.Response, error) {
	return f.do(c, r, "job")
}
func (f *fakeEngine) FS(_ context.Context, c core.Caller, r core.FSRequest) (*core.Response, error) {
	return f.do(c, r, "fs")
}
func (f *fakeEngine) Overview(_ context.Context, c core.Caller, r core.OverviewRequest) (*core.Response, error) {
	return f.do(c, r, "overview")
}
func (f *fakeEngine) Session(_ context.Context, c core.Caller, r core.SessionRequest) (*core.Response, error) {
	return f.do(c, r, "session")
}
func (f *fakeEngine) Policy(_ context.Context, c core.Caller, r core.PolicyRequest) (*core.Response, error) {
	return f.do(c, r, "policy")
}
func (f *fakeEngine) Wait(_ context.Context, c core.Caller, r core.WaitRequest) (*core.Response, error) {
	return f.do(c, r, "wait")
}

func (f *fakeEngine) snapshot() (core.Caller, any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.caller, f.last
}

// metricEngine adds a MetricsSource on top of fakeEngine.
type metricEngine struct{ fakeEngine }

func (*metricEngine) Metrics() []Metric {
	return []Metric{
		{Name: "ssh_mcp_ssh_connections", Help: "Open SSH connections.", Labels: map[string]string{"host": "prod"}, Value: 2},
		{Name: "ssh_mcp_ssh_connections", Labels: map[string]string{"host": "stg"}, Value: 1},
		{Name: "ssh_mcp_policy_denials_total", Type: "counter", Value: 7},
	}
}
