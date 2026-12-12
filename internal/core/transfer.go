package core

// Copy actions.
const (
	CopyUpload   = "upload"   // local -> host
	CopyDownload = "download" // host -> local
)

// CopyRequest copies files between the machine running ssh-mcp ("local")
// and a host over SFTP. A destination that is an existing directory (or ends
// in "/") receives the source under its own name, as with scp.
type CopyRequest struct {
	Action    string `json:"action" jsonschema:"upload (local->host) | download (host->local)"`
	Host      string `json:"host,omitempty"`
	Session   string `json:"session,omitempty"`
	Local     string `json:"local" jsonschema:"absolute path on the ssh-mcp machine (~ allowed)"`
	Remote    string `json:"remote" jsonschema:"path on the host (relative to the session cwd)"`
	Recursive bool   `json:"recursive,omitempty" jsonschema:"copy directories"`
}

// Forward actions.
const (
	ForwardOpen  = "open"
	ForwardList  = "list"
	ForwardClose = "close"
)

// ForwardRequest opens, lists or closes TCP port forwards. A local forward
// (ssh -L) listens on the ssh-mcp machine and connects from the host; a
// reverse one (ssh -R) listens on the host and connects locally. Forwards
// reconnect on their own when the SSH connection is lost.
type ForwardRequest struct {
	Action  string `json:"action" jsonschema:"open | list | close"`
	Host    string `json:"host,omitempty"`
	Session string `json:"session,omitempty"`
	// Name opens a preset from the config's forwards section.
	Name string `json:"name,omitempty"`
	// Remote: the target on the host (local forward) or the address the host
	// listens on (reverse); "5432" means localhost:5432.
	Remote string `json:"remote,omitempty"`
	// Local: the local listening address (local forward; default 127.0.0.1
	// and the remote port, or a free port if taken) or the local target
	// (reverse).
	Local   string `json:"local,omitempty"`
	Reverse bool   `json:"reverse,omitempty"`
	// ID selects the forward to close ("all" closes every forward).
	ID string `json:"id,omitempty"`
}
