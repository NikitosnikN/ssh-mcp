package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// maxBodyBytes bounds REST request bodies (fs write may carry file content).
const maxBodyBytes = 16 << 20

// CallerClientCLI is the core.Caller.Client for REST requests.
const CallerClientCLI = core.ClientCLI

type endpoint struct {
	name string
	call func(ctx context.Context, e core.Engine, c core.Caller, body []byte) (*core.Response, error)
}

// decodeCall builds an endpoint handler that decodes the JSON body into Req.
func decodeCall[Req any](name string, fn func(core.Engine, context.Context, core.Caller, Req) (*core.Response, error)) endpoint {
	return endpoint{name: name, call: func(ctx context.Context, e core.Engine, c core.Caller, body []byte) (*core.Response, error) {
		var req Req
		if len(body) > 0 {
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				return nil, core.Errf(core.ErrBadRequest, "invalid request body: %v", err)
			}
			if _, err := dec.Token(); !errors.Is(err, io.EOF) {
				return nil, core.Errf(core.ErrBadRequest, "invalid request body: trailing data")
			}
		}
		return fn(e, ctx, c, req)
	}}
}

var endpoints = []endpoint{
	decodeCall("run", func(e core.Engine, ctx context.Context, c core.Caller, r core.RunRequest) (*core.Response, error) {
		return e.Run(ctx, c, r)
	}),
	decodeCall("output", func(e core.Engine, ctx context.Context, c core.Caller, r core.OutputRequest) (*core.Response, error) {
		return e.Output(ctx, c, r)
	}),
	decodeCall("job", func(e core.Engine, ctx context.Context, c core.Caller, r core.JobRequest) (*core.Response, error) {
		return e.Job(ctx, c, r)
	}),
	decodeCall("fs", func(e core.Engine, ctx context.Context, c core.Caller, r core.FSRequest) (*core.Response, error) {
		return e.FS(ctx, c, r)
	}),
	decodeCall("overview", func(e core.Engine, ctx context.Context, c core.Caller, r core.OverviewRequest) (*core.Response, error) {
		return e.Overview(ctx, c, r)
	}),
	decodeCall("session", func(e core.Engine, ctx context.Context, c core.Caller, r core.SessionRequest) (*core.Response, error) {
		return e.Session(ctx, c, r)
	}),
	decodeCall("policy", func(e core.Engine, ctx context.Context, c core.Caller, r core.PolicyRequest) (*core.Response, error) {
		return e.Policy(ctx, c, r)
	}),
	decodeCall("wait", func(e core.Engine, ctx context.Context, c core.Caller, r core.WaitRequest) (*core.Response, error) {
		return e.Wait(ctx, c, r)
	}),
	decodeCall("logs", func(e core.Engine, ctx context.Context, c core.Caller, r core.LogsRequest) (*core.Response, error) {
		return e.Logs(ctx, c, r)
	}),
	decodeCall("host", func(e core.Engine, ctx context.Context, c core.Caller, r core.HostRequest) (*core.Response, error) {
		return e.Host(ctx, c, r)
	}),
	decodeCall("cp", func(e core.Engine, ctx context.Context, c core.Caller, r core.CopyRequest) (*core.Response, error) {
		return e.Copy(ctx, c, r)
	}),
	decodeCall("forward", func(e core.Engine, ctx context.Context, c core.Caller, r core.ForwardRequest) (*core.Response, error) {
		return e.Forward(ctx, c, r)
	}),
}

// restHandler serves POST /api/v1/<name>: JSON core request in, JSON
// core.Response out. Failures use {"error":{"code","message"}}.
func (s *Server) restHandler(ep endpoint) http.Handler {
	return s.requireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "bad_request", "use POST")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, core.ErrBadRequest, "request body too large or unreadable")
			return
		}
		caller, _ := r.Context().Value(callerKey{}).(core.Caller)
		resp, err := ep.call(r.Context(), s.eng, caller, body)
		if err != nil {
			code, status := classify(err)
			msg := err.Error()
			if code == core.ErrInternal && !isCoreError(err) {
				s.log.Error("engine error", "endpoint", ep.name, "err", err)
			}
			writeError(w, status, code, msg)
			return
		}
		if resp == nil {
			resp = &core.Response{}
		}
		writeJSON(w, http.StatusOK, resp)
	}))
}

type callerKey struct{}

// requireToken enforces bearer auth when tokens are configured and stores
// the resolved caller in the request context.
func (s *Server) requireToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := core.Caller{Client: CallerClientCLI}
		if s.tokens != nil {
			tok, ok := bearer(r)
			var i int
			if ok {
				i, ok = lookup(s.tokens, tok)
			}
			if !ok {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				writeError(w, http.StatusUnauthorized, core.ErrForbidden, "missing or invalid bearer token")
				return
			}
			c = s.tokens[i].Caller(CallerClientCLI)
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, c)))
	})
}

func isCoreError(err error) bool {
	var ce *core.Error
	return errors.As(err, &ce)
}

// classify maps an engine error to a core error code and HTTP status.
func classify(err error) (code string, status int) {
	var ce *core.Error
	if !errors.As(err, &ce) {
		return core.ErrInternal, http.StatusInternalServerError
	}
	switch ce.Code {
	case core.ErrBadRequest:
		return ce.Code, http.StatusBadRequest
	case core.ErrNotFound:
		return ce.Code, http.StatusNotFound
	case core.ErrForbidden:
		return ce.Code, http.StatusForbidden
	default:
		return core.ErrInternal, http.StatusInternalServerError
	}
}

type errorBody struct {
	Error core.Error `json:"error"`
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{Error: core.Error{Code: code, Msg: msg}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status = http.StatusInternalServerError
		b = []byte(`{"error":{"code":"internal","message":"encode response"}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}
