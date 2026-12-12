# AGENTS.md

Guidance for coding agents working on this repository. User-facing docs are
in [README.md](README.md); the full design and rationale is in
[docs/design.md](docs/design.md) — read the relevant section before changing
behaviour, and update it when behaviour changes.

## Ground rules

- Everything is in English: code, comments, docs, commit messages.
- Module path: `github.com/NikitosnikN/ssh-mcp`. Go 1.27. Branch `main`.
- Every change comes with tests. Before finishing run:
  `gofmt -l .`, `go vet ./...`, `go test -race -count=1 ./...`,
  `golangci-lint run ./...` (config in `.golangci.yml`, must stay at 0 issues).
- Keep files small (roughly < 400 lines); add a new file rather than growing
  a large one. Match the surrounding style; comments only where behaviour is
  not obvious.
- No real SSH hosts in unit tests: use `internal/sshtest`.
- Never print or log secrets; private keys are referenced by path only.

## Architecture

```
cmd/ssh-mcp ──► client (CLI, HTTP client) ──HTTP──► server ──► core.Engine
                                                      │            ▲
                                       mcpserver (/mcp)┘            │
                                                              engine (impl)
          sshpool · session · exec · output · policy · facts · sftpfs · logpat · audit
```

`core.Engine` (`internal/core`) is the single contract: one method per tool
(`Run, Output, Job, FS, Overview, Session, Policy, Wait, Logs, Host, Copy, Forward`), each taking
`(ctx, core.Caller, <Tool>Request)` and returning `*core.Response{Text, Data,
IsError, Failed, Confirm}`. The MCP tools, the REST endpoints
(`/api/v1/<tool>`) and the CLI commands are thin adapters over it — a new
feature is added to `core` first, then implemented in `engine`, then exposed
in `mcpserver`, `server/rest.go` and `client`.

## Packages

| Package | Responsibility |
|---|---|
| `cmd/ssh-mcp` | entry point; `serve` wiring (config → policy → engine → server), `policyGuard` adapter, `trust` |
| `internal/core` | request/response types, `Engine` interface, error codes (`core.Errf`) |
| `internal/config` | YAML config, defaults, validation, `Duration`/`ByteSize` |
| `internal/engine` | implements `core.Engine`: session resolution, mode ceilings, batch preflight via `Guard`, confirm tokens, bwrap probe/wrap, overview cache, wait and logs |
| `internal/sshpool` | SSH connections: auth, known_hosts, ProxyJump, keepalive, reconnect, channel limits, `Exec`, cached SFTP, `Trust` |
| `internal/session` | sessions (id, cwd, env, mode, idle TTL), command wrapper `Wrap` and the stderr trailer filter |
| `internal/exec` | batch runner (sequential/parallel, fail_fast/continue, timeouts, expect, since_last, budget), remote kill, background jobs |
| `internal/output` | per-session output store, shaping, compactors, query (grep/lines/jq), diff, result rendering |
| `internal/policy` | AST checks, readonly allowlist (`allowlist_<category>.go` + `checks_<category>.go`), standard denylist (`denylist*.go`), sensitive paths |
| `internal/facts` | overview script, parser and renderer |
| `internal/logpat` | log level detection, masking, template clustering, rendering |
| `internal/sftpfs` | SFTP read/ls/stat/atomic write/patch |
| `internal/transfer` | `cp`: planned, policy-checked, atomic upload/download of files and trees over SFTP |
| `internal/forward` | port-forward manager: local/reverse listeners, supervisor with reconnect backoff, state and traffic counters, status rendering and connect hints |
| `internal/mcpserver` | MCP tools and resources (go-sdk), elicitation for confirmations |
| `internal/server` | HTTP server: `/mcp`, `/api/v1/*`, `/healthz`, `/metrics`, bearer tokens, TLS |
| `internal/client` | CLI commands (urfave/cli v3), HTTP client, autostart/detach |
| `internal/audit` | JSONL audit log |
| `internal/sshtest` | in-process SSH server emulator for tests (real `bash` in a temp dir, fake handlers, fault injection) |

## Key invariants

- **Remote command wrapper** (`session.Wrap`): prints the shell PID as
  `\036SSHMCP-PID <pid>\036` on stderr, `cd`s into the session cwd (exit 201
  if it is gone), runs the command, then prints `\036SSHMCP <cwd>\036` on
  stderr. `session.TrailerFilter` strips both markers. Do not change the
  format without updating the filter and tests.
- **Policy is checked before anything runs.** A batch with one denied command
  runs nothing; a `Confirm` verdict returns a single-use token bound to the
  namespace, session, mode and exact command list.
- **Readonly**: AST + allowlist are always enforced; bwrap only relaxes
  file-write rules (redirects, `-o` outputs) because the sandbox makes `/`
  read-only. Without bwrap the strict rules apply.
- **Modes**: `full` is never reachable by the agent — only via config
  (`mode`/`max_mode`). Token `max_mode` and host `max_mode` are ceilings.
- **Sensitive paths** are denied in `standard` and `readonly`.
- **Host management** (`engine/hosts*.go`): MCP callers (`core.ClientMCP`)
  need `agents.manage_hosts`, can only pass secret *references*, get modes
  capped at `agents.max_mode` and `origin: agent`, and cannot touch
  operator-defined hosts. Secret values exist only on CLI/REST
  (`password_value`), go straight to the keyring and are never logged. Every
  add/rm rolls back memory, keyring and file on failure.
- Session ids are random (`s` + 6 chars); local dirs are
  `<storage.dir>/ssh-mcp-<sid>/` with an `.owner` file — never delete dirs
  owned by a live process.
- **Local paths** (`cp`) of MCP callers and token holders must lie under
  `transfer.local_roots` and match no deny pattern after symlink resolution
  (`engine/localpath.go`); every remote path passes the guard as a read.
  The whole tree is planned and checked before the first byte is written.
- **Forwards** belong to a namespace, not a session; they are refused in
  readonly, close with their host (`dropHost`) and on engine close. Reverse
  forwards from MCP need `agents.remote_forwards`; agents' local listeners
  are loopback-only.
- Remote timeouts/cancellation kill the process group over a separate
  channel (OpenSSH ignores signal requests for root).
- MCP tool descriptions and schemas are size-budgeted
  (`mcpserver` tests); keep descriptions short.

## Adding things

- **Readonly command**: add a `Rule` to the matching `allowlist_<category>.go`
  (custom argument checks in `checks_<category>.go`) and table cases in
  `policy_<category>_test.go`, covering both allowed uses and bypass attempts.
- **Denylisted (confirm) command**: `denylist_*.go` + `policy_denylist_test.go`.
- **Compactor**: `internal/output/compact.go` + golden test.
- **New tool**: `core` types → `engine` → `mcpserver` → `server/rest.go` →
  `client/cmd_<tool>.go`; update fakes in `mcpserver`/`server` tests, the
  README, SKILL.md and docs/design.md §8.
- Any user-visible change to tools, CLI flags or output format must also be
  reflected in [SKILL.md](SKILL.md) (the agent-facing guide).

## Tests

| Command | What |
|---|---|
| `make test` / `make race` | unit + integration against `sshtest` |
| `make fuzz` | all `Fuzz*` targets (`FUZZTIME`, default 30s) |
| `make lint` | golangci-lint |
| `make e2e-mock` | the built binary (serve, CLI, MCP client) against `sshtest`; no docker; also part of `make test` unless `-short` |
| `make e2e` | docker ubuntu sshd + bwrap, drives the built binary (`-tags e2e`); `SSH_MCP_E2E_POLICY=1` adds readonly cases |
| `make live` | against a real host (`-tags live`): `SSH_MCP_LIVE_HOST=user@addr SSH_MCP_LIVE_KEY=path`; creates and removes its own scratch dir |

Golden files are regenerated with `go test ./internal/<pkg> -update`; review
the diff before committing.

## Commits

Do not commit or push unless asked. Messages: short imperative summary line.

## Releases

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`: tests, then
`scripts/dist.sh` builds static binaries (linux/darwin amd64+arm64,
freebsd/amd64) with `-X main.version=<tag> -X main.commit=<sha>`, writes
`SHA256SUMS`, attests build provenance and creates the GitHub release.
`make dist` reproduces the archives locally. Tags with `-` (e.g. `v1.1.0-rc1`)
become prereleases. `ssh-mcp --version` prints `ssh-mcp <version> (<commit>, <go>, <os/arch>)`.
