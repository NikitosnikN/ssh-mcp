// Package server is the HTTP front end of ssh-mcp: MCP Streamable HTTP on
// /mcp, REST on /api/v1, plus /healthz and /metrics.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/mcpserver"
)

// mcpSessionIdle closes MCP protocol sessions that saw no request for this
// long. Engine sessions are independent and unaffected.
const mcpSessionIdle = time.Hour

// shutdownGrace bounds graceful shutdown before connections are cut (open SSE
// streams never end on their own).
const shutdownGrace = 5 * time.Second

// Server serves the engine over HTTP.
type Server struct {
	cfg     *config.Config
	eng     core.Engine
	tokens  []Token // nil = unauthenticated (loopback only)
	metrics *metrics
	log     *slog.Logger

	version    string
	structured bool

	handler http.Handler
	tls     bool
}

// Option customizes a Server.
type Option func(*Server)

// WithVersion sets the version reported to MCP clients.
func WithVersion(v string) Option { return func(s *Server) { s.version = v } }

// WithStructured makes MCP tool results also carry structuredContent.
func WithStructured(b bool) Option { return func(s *Server) { s.structured = b } }

// WithLogger sets the logger (default: discard).
func WithLogger(l *slog.Logger) Option { return func(s *Server) { s.log = l } }

// New validates the listener/auth configuration and builds the server.
//
// Rules: with no tokens file the server may only listen on a loopback
// address; any non-loopback address requires TLS (cert+key) and a tokens file.
func New(cfg *config.Config, eng core.Engine, opts ...Option) (*Server, error) {
	if cfg == nil || eng == nil {
		return nil, errors.New("server: config and engine are required")
	}
	s := &Server{cfg: cfg, eng: eng, metrics: newMetrics(), log: slog.New(slog.DiscardHandler)}
	for _, o := range opts {
		o(s)
	}
	h := cfg.HTTP
	if h.Listen == "" {
		h.Listen = "127.0.0.1:7422"
	}
	if (h.TLSCert == "") != (h.TLSKey == "") {
		return nil, errors.New("server: tls_cert and tls_key must be set together")
	}
	s.tls = h.TLSCert != ""
	if h.TokensFile != "" {
		toks, err := LoadTokens(h.TokensFile)
		if err != nil {
			return nil, err
		}
		s.tokens = toks
	}
	if !IsLoopbackAddr(h.Listen) {
		if !s.tls || s.tokens == nil {
			return nil, fmt.Errorf("server: refusing to listen on non-loopback address %q without TLS (--tls-cert/--tls-key) and a tokens file (http.tokens_file)", h.Listen)
		}
	}
	s.handler = s.buildHandler()
	return s, nil
}

// Handler returns the full HTTP handler (auth, routing, metrics); tests can
// mount it on httptest.NewServer.
func (s *Server) Handler() http.Handler { return s.handler }

// Authenticated reports whether bearer tokens are required.
func (s *Server) Authenticated() bool { return s.tokens != nil }

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Streamable HTTP is used in its default (stateful, SSE) mode:
	// elicitation (the confirm flow for denylisted commands) needs the
	// server->client SSE stream, which JSONResponse/Stateless would disable.
	srv := mcpserver.New(s.eng, mcpserver.Options{
		Structured: s.structured, Version: s.version, ManageHosts: s.cfg.Agents.ManageHosts,
	})
	mcpH := http.Handler(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{SessionTimeout: mcpSessionIdle}))
	if s.tokens != nil {
		mcpH = auth.RequireBearerToken(s.verifyMCP, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(mcpH)
	}
	mux.Handle("/mcp", s.instrument("mcp", mcpH))

	for _, ep := range endpoints {
		mux.Handle("/api/v1/"+ep.name, s.instrument(ep.name, s.restHandler(ep)))
	}

	mux.Handle("/healthz", s.instrument("healthz", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})))
	mux.Handle("/metrics", s.instrument("metrics", s.requireToken(http.HandlerFunc(s.serveMetrics))))
	mux.Handle("/", s.instrument("other", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, core.ErrNotFound, "no such endpoint")
	})))
	return mux
}

// verifyMCP is the go-sdk token verifier; it carries the resolved
// core.Caller in TokenInfo so MCP handlers can recover it.
func (s *Server) verifyMCP(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	i, ok := lookup(s.tokens, token)
	if !ok {
		return nil, auth.ErrInvalidToken
	}
	t := s.tokens[i]
	return mcpserver.NewTokenInfo(fmt.Sprintf("token-%d", i), t.Caller(mcpserver.ClientName)), nil
}

func (s *Server) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var src MetricsSource
	if ms, ok := s.eng.(MetricsSource); ok {
		src = ms
	}
	s.metrics.write(w, src)
}

// instrument counts requests per endpoint label and status code.
func (s *Server) instrument(endpoint string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		s.metrics.inFlight.Add(1)
		defer func() {
			s.metrics.inFlight.Add(-1)
			code := sw.code
			if code == 0 {
				code = http.StatusOK
			}
			if code == http.StatusUnauthorized {
				s.metrics.authFail.Add(1)
			}
			s.metrics.observe(endpoint, code, time.Since(start))
		}()
		next.ServeHTTP(sw, r)
	})
}

// ListenAndServe listens on cfg.HTTP.Listen and serves until ctx is
// cancelled, then shuts down gracefully.
func (s *Server) ListenAndServe(ctx context.Context) error {
	addr := s.cfg.HTTP.Listen
	if addr == "" {
		addr = "127.0.0.1:7422"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln (TLS when configured) until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	hs := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}
	errc := make(chan error, 1)
	go func() {
		var err error
		if s.tls {
			err = hs.ServeTLS(ln, s.cfg.HTTP.TLSCert, s.cfg.HTTP.TLSKey)
		} else {
			err = hs.Serve(ln)
		}
		errc <- err
	}()
	s.log.Info("listening", "addr", ln.Addr().String(), "tls", s.tls, "auth", s.tokens != nil)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil {
		_ = hs.Close()
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
