package core

// Caller.Client values set by the transports.
const (
	ClientMCP = "mcp" // MCP tool calls (agents)
	ClientCLI = "cli" // REST calls from the ssh-mcp CLI (operators)
)

// Host management actions.
const (
	HostAdd = "add"
	HostRm  = "rm"
)

// HostRequest adds or removes a host alias at runtime.
type HostRequest struct {
	Action     string `json:"action" jsonschema:"add | rm"`
	Alias      string `json:"alias"`
	Address    string `json:"address,omitempty" jsonschema:"host or user@host[:port]"`
	Port       int    `json:"port,omitempty"`
	User       string `json:"user,omitempty"`
	Identity   string `json:"identity,omitempty" jsonschema:"private key path on the server machine"`
	Password   string `json:"password,omitempty" jsonschema:"secret ref: env:NAME | file:/path | keyring"`
	Passphrase string `json:"passphrase,omitempty" jsonschema:"secret ref for an encrypted identity"`
	ProxyJump  string `json:"proxy_jump,omitempty"`
	SSHConfig  string `json:"ssh_config,omitempty" jsonschema:"Host alias in ~/.ssh/config to take settings from"`
	KnownHosts string `json:"known_hosts,omitempty"`
	Mode       string `json:"mode,omitempty" jsonschema:"readonly | standard (starting mode)"`
	MaxMode    string `json:"max_mode,omitempty" jsonschema:"readonly | standard (ceiling)"`
	Trust      bool   `json:"trust,omitempty" jsonschema:"record the host key now (TOFU)"`
	Replace    bool   `json:"replace,omitempty" jsonschema:"overwrite an existing alias"`
	Temporary  bool   `json:"temporary,omitempty" jsonschema:"do not save to the config file"`
	// KeepSecrets (rm) leaves keyring secrets of the host in place.
	KeepSecrets bool `json:"keep_secrets,omitempty"`

	// Secret values are accepted only from the CLI/REST, never from MCP.
	// They are stored in the OS keyring of the server and replaced by the
	// "keyring" reference.
	PasswordValue   string `json:"password_value,omitempty"`
	PassphraseValue string `json:"passphrase_value,omitempty"`
}
