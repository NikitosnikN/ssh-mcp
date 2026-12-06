package engine

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Wait limits.
const (
	waitDefaultTimeout  = 60 * time.Second
	waitMaxTimeout      = 15 * time.Minute
	waitDefaultInterval = time.Second
	waitMinInterval     = 200 * time.Millisecond
	waitMaxConds        = 32
	// waitGrace is how long the engine lets the remote script outlive the
	// requested timeout so that it can report its own final status.
	waitGrace = 15 * time.Second
)

// waitPlan is a validated wait request.
type waitPlan struct {
	conds    []core.WaitCond
	any      bool
	timeout  time.Duration
	interval time.Duration
}

// kind returns the (single) kind of condition i.
func (p *waitPlan) kind(i int) string { return p.conds[i].Kinds()[0] }

// remote reports whether condition i is checked by the remote script (all
// kinds except job).
func (p *waitPlan) remote(i int) bool { return p.kind(i) != core.WaitJob }

func (p *waitPlan) hasRemote() bool {
	for i := range p.conds {
		if p.remote(i) {
			return true
		}
	}
	return false
}

func (p *waitPlan) hasJobs() bool {
	for i := range p.conds {
		if !p.remote(i) {
			return true
		}
	}
	return false
}

func (p *waitPlan) modeName() string {
	if p.any {
		return "any"
	}
	return "all"
}

func badWait(i int, format string, a ...any) error {
	return core.Errf(core.ErrBadRequest, "for[%d]: %s", i, fmt.Sprintf(format, a...))
}

// planWait validates req and applies defaults.
func planWait(req core.WaitRequest) (*waitPlan, error) {
	if len(req.For) == 0 {
		return nil, core.Errf(core.ErrBadRequest, "no conditions: set for[] (port, tcp, http, service, file, log, unit, cmd, job, process)")
	}
	if len(req.For) > waitMaxConds {
		return nil, core.Errf(core.ErrBadRequest, "too many conditions (max %d)", waitMaxConds)
	}
	p := &waitPlan{conds: req.For, any: req.Any, timeout: waitDefaultTimeout, interval: waitDefaultInterval}
	if req.Timeout != "" {
		d, err := parseWaitDur("timeout", req.Timeout)
		if err != nil {
			return nil, err
		}
		if d <= 0 {
			return nil, core.Errf(core.ErrBadRequest, "invalid timeout %q: must be positive", req.Timeout)
		}
		if d > waitMaxTimeout {
			return nil, core.Errf(core.ErrBadRequest, "timeout %s exceeds the maximum of %s", req.Timeout, waitMaxTimeout)
		}
		p.timeout = d
	}
	if req.Interval != "" {
		d, err := parseWaitDur("interval", req.Interval)
		if err != nil {
			return nil, err
		}
		p.interval = max(d, waitMinInterval)
	}
	for i, c := range req.For {
		if err := validateCond(i+1, c); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// parseWaitDur accepts Go durations ("90s", "2m") and bare seconds ("30").
func parseWaitDur(field, s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		n, e2 := strconv.Atoi(s)
		if e2 != nil {
			return 0, core.Errf(core.ErrBadRequest, "invalid %s %q (e.g. 30s)", field, s)
		}
		d = time.Duration(n) * time.Second
	}
	return d, nil
}

// refiners lists which kinds each refining field applies to.
func validateCond(i int, c core.WaitCond) error {
	kinds := c.Kinds()
	switch len(kinds) {
	case 0:
		return badWait(i, "no condition kind set (port, tcp, http, service, file, log, unit, cmd, job, process)")
	case 1:
	default:
		return badWait(i, "exactly one condition kind allowed, got %s", strings.Join(kinds, "+"))
	}
	kind := kinds[0]
	applies := func(field string, set bool, ok ...string) error {
		if !set {
			return nil
		}
		for _, k := range ok {
			if k == kind {
				return nil
			}
		}
		return badWait(i, "%q does not apply to %s (only %s)", field, kind, strings.Join(ok, ", "))
	}
	for _, err := range []error{
		applies("status", c.Status != 0, core.WaitHTTP),
		applies("contains", c.Contains != "", core.WaitHTTP, core.WaitCmd),
		applies("state", c.State != "", core.WaitService),
		applies("pattern", c.Pattern != "", core.WaitLog, core.WaitUnit),
		applies("absent", c.Absent, core.WaitPort, core.WaitTCP, core.WaitFile, core.WaitProcess),
	} {
		if err != nil {
			return err
		}
	}
	switch kind {
	case core.WaitPort:
		if c.Port < 1 || c.Port > 65535 {
			return badWait(i, "invalid port %d", c.Port)
		}
	case core.WaitTCP:
		if _, port, err := net.SplitHostPort(c.TCP); err != nil || port == "" {
			return badWait(i, "invalid tcp %q, want host:port", c.TCP)
		}
	case core.WaitHTTP:
		u, err := url.Parse(c.HTTP)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return badWait(i, "invalid http url %q, want http(s)://host/...", c.HTTP)
		}
		if c.Status != 0 && (c.Status < 100 || c.Status > 599) {
			return badWait(i, "invalid status %d", c.Status)
		}
	case core.WaitService:
		if strings.HasPrefix(c.Service, "-") {
			return badWait(i, "invalid service name %q", c.Service)
		}
	case core.WaitLog, core.WaitUnit:
		if c.Pattern == "" {
			return badWait(i, "%s needs a pattern (ERE)", kind)
		}
		if kind == core.WaitUnit && strings.HasPrefix(c.Unit, "-") {
			return badWait(i, "invalid unit name %q", c.Unit)
		}
	case core.WaitCmd:
		if strings.TrimSpace(c.Cmd) == "" {
			return badWait(i, "empty cmd")
		}
	}
	return nil
}
