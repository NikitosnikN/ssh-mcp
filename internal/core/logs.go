package core

// LogsRequest asks for a compact summary of logs: journald, a file or a
// docker container. Exactly one source (Unit, File, Docker or Journal) must
// be set.
type LogsRequest struct {
	Host    string `json:"host,omitempty" jsonschema:"host alias (uses its default session)"`
	Session string `json:"session,omitempty" jsonschema:"session id, e.g. s1"`

	Unit    string `json:"unit,omitempty" jsonschema:"systemd unit (journalctl -u)"`
	File    string `json:"file,omitempty" jsonschema:"log file path"`
	Docker  string `json:"docker,omitempty" jsonschema:"container name or id"`
	Journal bool   `json:"journal,omitempty" jsonschema:"whole system journal"`

	Since string `json:"since,omitempty" jsonschema:"10m | 2h | 1d | RFC3339 | boot"`
	Lines int    `json:"lines,omitempty" jsonschema:"tail N lines to scan (default 2000, max 20000)"`
	Level string `json:"level,omitempty" jsonschema:"minimum level: debug|info|warn|error|crit"`
	Grep  string `json:"grep,omitempty" jsonschema:"ERE filter applied on the host"`

	Raw       bool `json:"raw,omitempty" jsonschema:"no clustering, just the shaped tail"`
	SinceLast bool `json:"since_last,omitempty" jsonschema:"only entries after the previous call for this source"`
	// Group defaults to true; send false for the same effect as Raw with
	// level detection kept.
	Group        *bool  `json:"group,omitempty" jsonschema:"cluster similar lines (default true)"`
	MaxTemplates int    `json:"max_templates,omitempty" jsonschema:"templates to show (default 40)"`
	BudgetTokens int    `json:"budget_tokens,omitempty"`
	Sort         string `json:"sort,omitempty" jsonschema:"severity (default) | count | time"`
}

// Defaults and limits of LogsRequest.Lines.
const (
	LogsDefaultLines = 2000
	LogsMaxLines     = 20000
)

// Grouped reports whether clustering is requested.
func (r LogsRequest) Grouped() bool { return !r.Raw && (r.Group == nil || *r.Group) }
