// Package client is the thin, stateless HTTP client of the ssh-mcp REST API
// (/api/v1) and the implementation of the ssh-mcp CLI commands.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// DefaultURL is the address of a locally started server.
const DefaultURL = "http://127.0.0.1:7422"

// maxResponseBytes bounds how much of a server response is read.
const maxResponseBytes = 64 << 20

// Client calls the REST API of one server.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client // nil = http.DefaultClient (no timeout: runs can be long)
}

// APIError is an error answered by the server ({"error":{code,message}}).
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("server returned %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// TransportError means the server could not be reached or its answer was
// not understood.
type TransportError struct{ Err error }

func (e *TransportError) Error() string { return e.Err.Error() }
func (e *TransportError) Unwrap() error { return e.Err }

func (c *Client) httpc() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) newRequest(ctx context.Context, method, path string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, &TransportError{err}
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

// Call POSTs req (a core request struct) to /api/v1/<endpoint>.
func (c *Client) Call(ctx context.Context, endpoint string, req any) (*core.Response, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	hr, err := c.newRequest(ctx, http.MethodPost, "/api/v1/"+endpoint, body)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpc().Do(hr)
	if err != nil {
		return nil, &TransportError{err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, &TransportError{err}
	}
	if resp.StatusCode != http.StatusOK {
		var eb struct {
			Error core.Error `json:"error"`
		}
		if json.Unmarshal(data, &eb) == nil && eb.Error.Msg != "" {
			return nil, &APIError{Status: resp.StatusCode, Code: eb.Error.Code, Message: eb.Error.Msg}
		}
		return nil, &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(data))}
	}
	var out core.Response
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, &TransportError{fmt.Errorf("decode response: %w", err)}
	}
	return &out, nil
}

// Healthz returns nil when the server answers /healthz with 200.
func (c *Client) Healthz(ctx context.Context) error {
	hr, err := c.newRequest(ctx, http.MethodGet, "/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpc().Do(hr)
	if err != nil {
		return &TransportError{err}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: status %d", resp.StatusCode)
	}
	return nil
}

// ShouldAutostart decides whether a failed call should be answered by
// starting a local server and retrying: only when autostart is enabled, the
// failure is "connection refused", and the URL points to a loopback http
// address (never start a server on behalf of a remote URL).
func ShouldAutostart(rawURL string, disabled bool, err error) bool {
	if disabled || !isConnRefused(err) {
		return false
	}
	return IsLoopbackURL(rawURL)
}

func isConnRefused(err error) bool {
	var te *TransportError
	if !errors.As(err, &te) {
		return false
	}
	return errors.Is(te.Err, syscall.ECONNREFUSED)
}

// IsLoopbackURL reports whether rawURL is an http URL for a loopback host.
func IsLoopbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// HostPort returns host:port of rawURL, defaulting the port by scheme.
func HostPort(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid url %q", rawURL)
	}
	if u.Port() != "" {
		return u.Host, nil
	}
	port := "80"
	if u.Scheme == "https" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}
