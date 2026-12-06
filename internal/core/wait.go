package core

// Condition kinds of WaitCond; exactly one of the matching fields is set.
const (
	WaitPort    = "port"
	WaitTCP     = "tcp"
	WaitHTTP    = "http"
	WaitService = "service"
	WaitFile    = "file"
	WaitLog     = "log"
	WaitUnit    = "unit"
	WaitCmd     = "cmd"
	WaitJob     = "job"
	WaitProcess = "process"
)

// Wait limits.
const (
	WaitDefaultTimeout  = "60s"
	WaitDefaultInterval = "1s"
)

// WaitRequest blocks until conditions hold on a host, in one call.
type WaitRequest struct {
	Host     string     `json:"host,omitempty"`
	Session  string     `json:"session,omitempty"`
	For      []WaitCond `json:"for" jsonschema:"each item sets one kind"`
	Any      bool       `json:"any,omitempty" jsonschema:"default: all must hold"`
	Timeout  string     `json:"timeout,omitempty" jsonschema:"default 60s, max 15m"`
	Interval string     `json:"interval,omitempty"`
}

// WaitCond is one condition. Exactly one kind field (port, tcp, http,
// service, file, log, unit, cmd, job, process) must be set; the other
// fields only refine that kind:
//
//	http:    Status (default any 2xx/3xx), Contains (body)
//	service: State (default active)
//	log/unit: Pattern (ERE, required); only lines written after the wait started count
//	cmd:     Contains (stdout)
//	port/tcp/file/process: Absent (wait until gone)
type WaitCond struct {
	Port     int    `json:"port,omitempty"`
	TCP      string `json:"tcp,omitempty" jsonschema:"host:port reachable"`
	HTTP     string `json:"http,omitempty" jsonschema:"URL, 2xx/3xx unless status"`
	Service  string `json:"service,omitempty"`
	File     string `json:"file,omitempty"`
	Log      string `json:"log,omitempty" jsonschema:"file; new lines only"`
	Unit     string `json:"unit,omitempty"`
	Cmd      string `json:"cmd,omitempty" jsonschema:"exits 0 (policy applies)"`
	Job      string `json:"job,omitempty"`
	Process  string `json:"process,omitempty"`
	Status   int    `json:"status,omitempty"`
	Contains string `json:"contains,omitempty"`
	State    string `json:"state,omitempty"`
	Pattern  string `json:"pattern,omitempty" jsonschema:"ERE for log/unit"`
	Absent   bool   `json:"absent,omitempty" jsonschema:"port/tcp/file/process gone"`
}

// Kinds returns the kinds that are set, in a fixed order.
func (c WaitCond) Kinds() []string {
	var k []string
	add := func(set bool, name string) {
		if set {
			k = append(k, name)
		}
	}
	add(c.Port != 0, WaitPort)
	add(c.TCP != "", WaitTCP)
	add(c.HTTP != "", WaitHTTP)
	add(c.Service != "", WaitService)
	add(c.File != "", WaitFile)
	add(c.Log != "", WaitLog)
	add(c.Unit != "", WaitUnit)
	add(c.Cmd != "", WaitCmd)
	add(c.Job != "", WaitJob)
	add(c.Process != "", WaitProcess)
	return k
}

// Wait outcomes.
const (
	WaitOK        = "ok"
	WaitTimeout   = "timeout"
	WaitCancelled = "cancelled"
	WaitFailed    = "failed" // a job condition can never be met (killed or lost)
)

// WaitCondResult is the final state of one condition.
type WaitCondResult struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Met    bool   `json:"met"`
	Value  string `json:"value,omitempty"` // last observed value (http code, service state, matched line, ...)
	Absent bool   `json:"absent,omitempty" jsonschema:"port/tcp/file/process gone"`
}

// WaitResult is the structured form (Response.Data) of a wait call.
type WaitResult struct {
	Status     string           `json:"status"` // ok | timeout | cancelled
	Mode       string           `json:"mode"`   // all | any
	ElapsedMS  int64            `json:"elapsed_ms"`
	TimeoutMS  int64            `json:"timeout_ms"`
	Met        int              `json:"met"`
	Total      int              `json:"total"`
	Conditions []WaitCondResult `json:"conditions"`
}
