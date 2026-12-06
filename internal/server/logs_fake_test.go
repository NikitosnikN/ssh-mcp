package server

import (
	"context"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func (f *fakeEngine) Logs(_ context.Context, c core.Caller, r core.LogsRequest) (*core.Response, error) {
	return f.do(c, r, "logs")
}
