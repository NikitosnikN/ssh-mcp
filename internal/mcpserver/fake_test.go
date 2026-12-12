package mcpserver

import (
	"context"
	"sync"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// fakeEngine records calls and answers from configurable functions.
type fakeEngine struct {
	mu      sync.Mutex
	callers []core.Caller
	runs    []core.RunRequest
	outputs []core.OutputRequest
	sess    []core.SessionRequest
	waits   []core.WaitRequest
	waitFn  func(core.WaitRequest) (*core.Response, error)
	logs    []core.LogsRequest
	logsFn  func(core.LogsRequest) (*core.Response, error)
	hosts   []core.HostRequest
	copies  []core.CopyRequest
	fwds    []core.ForwardRequest

	runFn     func(core.RunRequest) (*core.Response, error)
	outputFn  func(core.OutputRequest) (*core.Response, error)
	sessionFn func(core.SessionRequest) (*core.Response, error)
}

var _ core.Engine = (*fakeEngine)(nil)

func (f *fakeEngine) note(c core.Caller) {
	f.mu.Lock()
	f.callers = append(f.callers, c)
	f.mu.Unlock()
}

func (f *fakeEngine) Run(_ context.Context, c core.Caller, r core.RunRequest) (*core.Response, error) {
	f.note(c)
	f.mu.Lock()
	f.runs = append(f.runs, r)
	f.mu.Unlock()
	if f.runFn != nil {
		return f.runFn(r)
	}
	return &core.Response{Text: "ran"}, nil
}

func (f *fakeEngine) Output(_ context.Context, c core.Caller, r core.OutputRequest) (*core.Response, error) {
	f.note(c)
	f.mu.Lock()
	f.outputs = append(f.outputs, r)
	f.mu.Unlock()
	if f.outputFn != nil {
		return f.outputFn(r)
	}
	return &core.Response{Text: "out " + r.ID}, nil
}

func (f *fakeEngine) Job(_ context.Context, c core.Caller, _ core.JobRequest) (*core.Response, error) {
	f.note(c)
	return &core.Response{Text: "job"}, nil
}

func (f *fakeEngine) FS(_ context.Context, c core.Caller, _ core.FSRequest) (*core.Response, error) {
	f.note(c)
	return &core.Response{Text: "fs"}, nil
}

func (f *fakeEngine) Overview(_ context.Context, c core.Caller, _ core.OverviewRequest) (*core.Response, error) {
	f.note(c)
	return &core.Response{Text: "overview"}, nil
}

func (f *fakeEngine) Session(_ context.Context, c core.Caller, r core.SessionRequest) (*core.Response, error) {
	f.note(c)
	f.mu.Lock()
	f.sess = append(f.sess, r)
	f.mu.Unlock()
	if f.sessionFn != nil {
		return f.sessionFn(r)
	}
	return &core.Response{Text: "session " + r.Action}, nil
}

func (f *fakeEngine) Policy(_ context.Context, c core.Caller, _ core.PolicyRequest) (*core.Response, error) {
	f.note(c)
	return &core.Response{Text: "policy"}, nil
}

func (f *fakeEngine) Wait(_ context.Context, c core.Caller, r core.WaitRequest) (*core.Response, error) {
	f.note(c)
	f.mu.Lock()
	f.waits = append(f.waits, r)
	f.mu.Unlock()
	if f.waitFn != nil {
		return f.waitFn(r)
	}
	return &core.Response{Text: "wait ok"}, nil
}
