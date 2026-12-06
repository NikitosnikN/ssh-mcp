package server

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Metric is one sample contributed by a MetricsSource.
type Metric struct {
	Name   string // e.g. ssh_mcp_ssh_connections
	Help   string
	Type   string // "counter" or "gauge" (default gauge)
	Labels map[string]string
	Value  float64
}

// MetricsSource may be implemented by the engine to expose its own metrics
// (open connections, channels, commands, policy denials, shaping bytes).
type MetricsSource interface {
	Metrics() []Metric
}

type reqKey struct {
	endpoint string
	code     int
}

type durAgg struct {
	sum   float64
	count uint64
}

type metrics struct {
	mu       sync.Mutex
	requests map[reqKey]uint64
	durs     map[string]*durAgg
	inFlight atomic.Int64
	authFail atomic.Uint64
	start    time.Time
}

func newMetrics() *metrics {
	return &metrics{requests: map[reqKey]uint64{}, durs: map[string]*durAgg{}, start: time.Now()}
}

func (m *metrics) observe(endpoint string, code int, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[reqKey{endpoint, code}]++
	a := m.durs[endpoint]
	if a == nil {
		a = &durAgg{}
		m.durs[endpoint] = a
	}
	a.sum += d.Seconds()
	a.count++
}

// write renders the Prometheus text exposition format.
func (m *metrics) write(w io.Writer, src MetricsSource) {
	m.mu.Lock()
	reqs := make([]reqKey, 0, len(m.requests))
	for k := range m.requests {
		reqs = append(reqs, k)
	}
	sort.Slice(reqs, func(i, j int) bool {
		if reqs[i].endpoint != reqs[j].endpoint {
			return reqs[i].endpoint < reqs[j].endpoint
		}
		return reqs[i].code < reqs[j].code
	})
	counts := make([]uint64, len(reqs))
	for i, k := range reqs {
		counts[i] = m.requests[k]
	}
	eps := make([]string, 0, len(m.durs))
	for e := range m.durs {
		eps = append(eps, e)
	}
	sort.Strings(eps)
	durs := make([]durAgg, len(eps))
	for i, e := range eps {
		durs[i] = *m.durs[e]
	}
	m.mu.Unlock()

	fmt.Fprintln(w, "# HELP ssh_mcp_http_requests_total HTTP requests by endpoint and status code.")
	fmt.Fprintln(w, "# TYPE ssh_mcp_http_requests_total counter")
	for i, k := range reqs {
		fmt.Fprintf(w, "ssh_mcp_http_requests_total{endpoint=%q,code=\"%d\"} %d\n", k.endpoint, k.code, counts[i])
	}
	fmt.Fprintln(w, "# HELP ssh_mcp_http_request_duration_seconds Total time spent serving requests.")
	fmt.Fprintln(w, "# TYPE ssh_mcp_http_request_duration_seconds summary")
	for i, e := range eps {
		fmt.Fprintf(w, "ssh_mcp_http_request_duration_seconds_sum{endpoint=%q} %g\n", e, durs[i].sum)
		fmt.Fprintf(w, "ssh_mcp_http_request_duration_seconds_count{endpoint=%q} %d\n", e, durs[i].count)
	}
	fmt.Fprintln(w, "# HELP ssh_mcp_http_requests_in_flight Requests currently being served.")
	fmt.Fprintln(w, "# TYPE ssh_mcp_http_requests_in_flight gauge")
	fmt.Fprintf(w, "ssh_mcp_http_requests_in_flight %d\n", m.inFlight.Load())
	fmt.Fprintln(w, "# HELP ssh_mcp_auth_failures_total Requests rejected for a missing or invalid bearer token.")
	fmt.Fprintln(w, "# TYPE ssh_mcp_auth_failures_total counter")
	fmt.Fprintf(w, "ssh_mcp_auth_failures_total %d\n", m.authFail.Load())
	fmt.Fprintln(w, "# HELP ssh_mcp_uptime_seconds Server uptime.")
	fmt.Fprintln(w, "# TYPE ssh_mcp_uptime_seconds gauge")
	fmt.Fprintf(w, "ssh_mcp_uptime_seconds %g\n", time.Since(m.start).Seconds())

	if src != nil {
		writeSource(w, src.Metrics())
	}
}

// writeSource groups engine metrics by name so HELP/TYPE appear once.
func writeSource(w io.Writer, ms []Metric) {
	byName := map[string][]Metric{}
	var names []string
	for _, mt := range ms {
		if _, ok := byName[mt.Name]; !ok {
			names = append(names, mt.Name)
		}
		byName[mt.Name] = append(byName[mt.Name], mt)
	}
	sort.Strings(names)
	for _, n := range names {
		group := byName[n]
		typ := group[0].Type
		if typ == "" {
			typ = "gauge"
		}
		if group[0].Help != "" {
			fmt.Fprintf(w, "# HELP %s %s\n", n, group[0].Help)
		}
		fmt.Fprintf(w, "# TYPE %s %s\n", n, typ)
		for _, mt := range group {
			fmt.Fprintf(w, "%s%s %g\n", n, formatLabels(mt.Labels), mt.Value)
		}
	}
}

func formatLabels(l map[string]string) string {
	if len(l) == 0 {
		return ""
	}
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%q", k, l[k])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// statusWriter records the response status; it forwards Flush so SSE works.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(c int) {
	if s.code == 0 {
		s.code = c
	}
	s.ResponseWriter.WriteHeader(c)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Flush() {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
