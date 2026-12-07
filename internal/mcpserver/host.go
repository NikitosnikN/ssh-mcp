package mcpserver

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const hostDescription = "Add or remove SSH hosts (aliases). Secrets only as refs env:/file:/keyring."

// hostInput is the MCP view of core.HostRequest. It deliberately has no
// secret value fields: agents may only reference secrets, never inline them.
type hostInput struct {
	Action     string `json:"action" jsonschema:"add | rm"`
	Alias      string `json:"alias"`
	Address    string `json:"address,omitempty" jsonschema:"host or user@host[:port]"`
	Port       int    `json:"port,omitempty"`
	User       string `json:"user,omitempty"`
	Identity   string `json:"identity,omitempty" jsonschema:"private key path on the server"`
	Password   string `json:"password,omitempty" jsonschema:"ref: env:NAME | file:/path | keyring"`
	Passphrase string `json:"passphrase,omitempty" jsonschema:"ref for an encrypted identity"`
	ProxyJump  string `json:"proxy_jump,omitempty"`
	SSHConfig  string `json:"ssh_config,omitempty" jsonschema:"~/.ssh/config Host alias"`
	KnownHosts string `json:"known_hosts,omitempty"`
	Mode       string `json:"mode,omitempty"`
	MaxMode    string `json:"max_mode,omitempty"`
	Trust      bool   `json:"trust,omitempty" jsonschema:"record host key now (TOFU)"`
	Replace    bool   `json:"replace,omitempty"`
	Temporary  bool   `json:"temporary,omitempty" jsonschema:"do not save to config"`
	// KeepSecrets applies to rm.
	KeepSecrets bool `json:"keep_secrets,omitempty"`
}

func (in hostInput) request() core.HostRequest {
	return core.HostRequest{
		Action: in.Action, Alias: in.Alias, Address: in.Address, Port: in.Port, User: in.User,
		Identity: in.Identity, Password: in.Password, Passphrase: in.Passphrase,
		ProxyJump: in.ProxyJump, SSHConfig: in.SSHConfig, KnownHosts: in.KnownHosts,
		Mode: in.Mode, MaxMode: in.MaxMode, Trust: in.Trust, Replace: in.Replace,
		Temporary: in.Temporary, KeepSecrets: in.KeepSecrets,
	}
}

func addHostTool(h *handlers, s *mcp.Server, eng core.Engine) {
	addTool(h, s, "host", hostDescription, schemaFor[hostInput](nil),
		func(ctx context.Context, _ *mcp.CallToolRequest, c core.Caller, in hostInput) (*core.Response, error) {
			return eng.Host(ctx, c, in.request())
		})
}
