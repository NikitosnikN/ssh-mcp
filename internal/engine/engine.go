// Package engine wires sessions, execution, policy and output storage into
// a core.Engine.
package engine

import (
	"context"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Engine is the core engine. Placeholder until the engine milestone lands.
type Engine struct {
	cfg *config.Config
}

var _ core.Engine = (*Engine)(nil)

// New builds an engine from config.
func New(cfg *config.Config) (*Engine, error) { return &Engine{cfg: cfg}, nil }

// Close releases SSH connections and session storage.
func (e *Engine) Close() error { return nil }

func notImpl() error { return core.Errf(core.ErrInternal, "not implemented yet") }

func (e *Engine) Run(context.Context, core.Caller, core.RunRequest) (*core.Response, error) {
	return nil, notImpl()
}
func (e *Engine) Output(context.Context, core.Caller, core.OutputRequest) (*core.Response, error) {
	return nil, notImpl()
}
func (e *Engine) Job(context.Context, core.Caller, core.JobRequest) (*core.Response, error) {
	return nil, notImpl()
}
func (e *Engine) FS(context.Context, core.Caller, core.FSRequest) (*core.Response, error) {
	return nil, notImpl()
}
func (e *Engine) Overview(context.Context, core.Caller, core.OverviewRequest) (*core.Response, error) {
	return nil, notImpl()
}
func (e *Engine) Session(context.Context, core.Caller, core.SessionRequest) (*core.Response, error) {
	return nil, notImpl()
}
func (e *Engine) Policy(context.Context, core.Caller, core.PolicyRequest) (*core.Response, error) {
	return nil, notImpl()
}
