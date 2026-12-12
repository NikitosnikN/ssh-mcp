# ssh-mcp

Long-lived SSH sessions for AI agents. One Go binary that runs as an
**MCP server over HTTP** (`/mcp`) and as a **CLI** that talks to the same
server (`/api/v1`). Two interfaces, one engine.

Instead of a fresh `ssh host '…'` per question, the agent keeps a session
open: the connection, working directory and environment survive between
calls, commands run in batches, output is shaped before it reaches the model,
and a policy layer decides what may run.

```
agent ──MCP/HTTP──┐
                  ├─► ssh-mcp serve ──► pool of SSH connections ──► host
you / scripts ─CLI┘      (sessions, policy, output store, audit)
```

## Why ssh-mcp

Most SSH bridges for agents run one command per tool call and return raw
stdout. They either pass the command through with a regex allow/deny list on
the command string, or they serialise everything through one interactive
shell. ssh-mcp is built around how agents actually inspect and operate a
server:

| Typical SSH MCP server | ssh-mcp |
|---|---|
| One command per tool call, so every question costs a round trip and a model turn | **Batches**: many commands per call, sequential or parallel, `fail_fast` or `continue`, per-command and total timeouts |
| Either stateless (`cd` is lost) or a single interactive shell that runs commands one at a time | **Sessions without a shared shell**: each command gets its own channel on a persistent connection, while `cwd` and `env` carry over. Commands can run in parallel, and a hung command doesn't block the session |
| Raw, often hard-truncated output goes straight into the context | **Token economy**: output is shaped (ANSI/progress stripping, deduplication, table compaction, head+tail truncation, secret redaction). The full output stays on the server and can be queried later with grep, line ranges or jq. `expect` + `quiet` returns just `N/N ok`, and `since_last` returns diffs |
| Regex allowlist on the raw command string. Safe use means banning pipes, redirects and `$(…)`, which leaves the agent nearly blind | **Readonly mode with real parsing**: the shell AST is checked, including pipes, substitutions and wrappers like `sudo`/`xargs`/`timeout`. A large per-command allowlist covers subcommands and flags. Where `bwrap` is available, readonly commands also run in a kernel-enforced read-only sandbox |
| Destructive commands are blocked by a blacklist, or gated by a separate "dangerous" tool or a profile-wide approval switch | **Confirm, don't block**: in `standard` mode, everything runs except a curated denylist (recursive deletes of top-level paths, `mkfs`, `dd` to devices, firewall flush, force push, …). Those need a one-time confirmation via MCP elicitation, a token, or `--yes`. Sensitive paths are always denied |
| A generic `exec` tool, so the agent writes its own polling loops, log greps and health scripts | **Operations tools**: `overview` (host health in about 10 lines), `logs` (clustering into templates with counts, level filter, "new since last call" cursor), `wait` (port/http/service/file/log/job/process conditions checked on the server), `fs` (line-range reads, atomic writes, exact patches) |
| A timeout stops waiting but can leave the remote process running, especially as root, where OpenSSH ignores signal requests | **Timeouts kill the remote process group** over a separate channel. Background jobs survive disconnects and are read incrementally |
| A stdio process per MCP client, reachable only through MCP | **One long-lived HTTP server, two interfaces**: MCP for agents, and a CLI for shell-only agents, scripts and humans, sharing sessions and output. Optional TLS, bearer tokens with namespaces, per-token host lists and mode ceilings, an audit log and metrics |
| Node/Python runtime, `npx` installs | **A single static Go binary** |

## Features

- **Sessions.** One SSH connection per `user@host:port`, multiplexed channels,
  keepalive, transparent reconnect. A session tracks `cwd` and `env`; `cd` in
  one call is still in effect in the next one.
- **Batches.** Many commands per call, sequentially or in parallel, with
  `fail_fast` or `continue`, per-command and total timeouts. The whole batch
  is checked by the policy before anything runs. Timeouts kill the remote
  process group (also for root, where OpenSSH ignores signal requests).
- **Background jobs.** `--bg` starts a detached job; read its output
  incrementally, wait for it, or kill it.
- **Modes and policy.**
  - `standard` (default): everything runs, except a denylist of destructive
    commands (`rm -rf /`, `mkfs`, `dd of=/dev/…`, `reboot`, `iptables -F`,
    `git push --force`, …) that require confirmation (MCP elicitation, a
    one-time `confirm_token`, or `--yes` in the CLI).
  - `readonly`: chosen by the agent per session or per call. Commands are
    parsed (mvdan/sh AST) and matched against a large allowlist of read-only
    commands (files/text, system, services/logs, network incl. `curl`,
    packages, docker/kubectl/helm, disks, git, tools). If `bwrap` works on the
    host, readonly commands additionally run in a read-only bubblewrap
    sandbox.
  - `full`: no checks; only grantable through config (`max_mode`).
  - Sensitive paths (`/etc/shadow`, private keys, …) are denied in all modes
    except `full`.
- **Token economy.** Compact text results, ANSI/progress stripping, duplicate
  line folding, head+tail truncation, secret redaction, compactors for `ss`,
  `docker ps`, `ps`, `df`, `systemctl status`; `expect` + `quiet` assertions
  (`20/20 ok`), `since_last` diffs, token budgets. Full output is kept on the
  server and can be sliced later (`out o12 --grep … --lines …`).
- **`overview`.** A ~10-line host health snapshot (OS, load, memory, disks,
  RAID, listening ports, failed units, top processes, pending updates, recent
  errors).
- **`logs`.** journald units, files, docker containers or the whole journal,
  clustered into templates with counts (`×312 W sshd: Connection reset by
  <IP> port <NUM> [preauth]`), level/grep/since filters and a "new since last
  call" cursor.
- **`wait`.** Block server-side until conditions hold: port, tcp, http
  status/body, service state, file, new log line, command, job, process.
- **`fs`.** SFTP read with line ranges, `ls`, `stat`, atomic `write`, exact
  `patch`.
- **`cp`.** Copy files and directory trees between this machine and a host
  in either direction, scp-style (`ssh-mcp cp -r ./site prod:/var/www/`).
  Atomic writes (temp file + rename), symlinks skipped, every path checked by
  the policy before anything is copied; uploads are refused in readonly.
- **`forward`.** Long-lived TCP port forwards: local (`-L`, the default) and
  reverse (`-R`). A supervisor reconnects with backoff when the SSH
  connection drops, keeping the local port; `forward list` shows the state
  (`up`, `reconnecting (attempt 3, next in 4s): …`, `failed`), connections
  and traffic. Ports default to the remote one (or a free one), well-known
  ports get a ready connect hint (`psql -h 127.0.0.1 -p 5432 …`), and config
  presets can start with the server.
- **HTTP server.** Loopback by default; TLS + bearer tokens with namespaces,
  allowed hosts and a max mode per token; `/healthz`, `/metrics`.
- **Audit.** One JSONL record per command with policy decision, exit,
  duration and raw/shaped byte counts.

## Install

Prebuilt binaries for linux, macOS and FreeBSD (amd64/arm64) are attached to every
[GitHub release](https://github.com/NikitosnikN/ssh-mcp/releases), together with a
`SHA256SUMS` file and a signed build provenance attestation:

```sh
V=1.0.0; OS=linux; ARCH=amd64   # or darwin / arm64, freebsd
base=https://github.com/NikitosnikN/ssh-mcp/releases/download/v$V
curl -fLO "$base/ssh-mcp_${V}_${OS}_${ARCH}.tar.gz" -fLO "$base/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing     # macOS: shasum -a 256 -c ...
gh attestation verify "ssh-mcp_${V}_${OS}_${ARCH}.tar.gz" --repo NikitosnikN/ssh-mcp   # optional
tar -xzf "ssh-mcp_${V}_${OS}_${ARCH}.tar.gz"
install "ssh-mcp_${V}_${OS}_${ARCH}/ssh-mcp" ~/.local/bin/
ssh-mcp --version
```

From source (Go 1.27+):

```sh
go install github.com/NikitosnikN/ssh-mcp/cmd/ssh-mcp@latest
# or
make build   # → bin/ssh-mcp
```

Remote hosts need a POSIX shell; `bwrap` is optional.

## Configure

`~/.config/ssh-mcp/config.yaml` (override with `--config` or `$SSH_MCP_CONFIG`):

```yaml
defaults:
  mode: standard            # starting mode of new sessions
  idle_ttl: 30m             # idle sessions are closed and their outputs removed
  storage: {dir: /tmp, max_size: 1GiB, inline_max: 64KiB}
  output: {max_lines: 60, max_bytes: 8KiB, max_total: 24KiB}
  max_parallel: 8
  command_timeout: 60s

hosts:
  prod:
    address: 203.0.113.10
    user: root
    identity: ~/.ssh/id_ed25519   # a path; the key never reaches the model
    passphrase: keyring           # encrypted key: keyring | env:NAME | file:/path
    readonly: {sandbox: auto}     # auto | bwrap | none
  legacy:
    address: 198.51.100.7
    user: deploy
    password: env:LEGACY_PW       # keyring | env:NAME | file:/path — never plaintext
  staging:
    ssh_config: staging           # take address/user/key from ~/.ssh/config
  critical:
    address: 10.0.0.5
    mode: readonly
    max_mode: readonly            # the agent cannot leave readonly

policy:
  extra_allow:
    - {cmd: clickhouse-client, require: ["--readonly=1"]}
  deny_paths: ["/srv/secrets/**"]

http:
  listen: 127.0.0.1:7422
  # tls_cert, tls_key, tokens_file — required for non-loopback listen

audit:
  file: ~/.local/state/ssh-mcp/audit.jsonl

agents:
  manage_hosts: false       # true: MCP clients get a `host` tool (add/rm hosts)
  max_mode: standard        # ceiling for hosts added by agents (never above this)
  remote_forwards: false    # true: MCP clients may open reverse (-R) forwards

transfer:                   # limits cp for MCP clients and token holders
  local_roots: [~/work, /tmp]   # default: home and the temp dir
  deny_local: ["**/*.pem"]      # on top of the built-in list (keys, rc files, ssh-mcp config)

forwards:                   # named presets: ssh-mcp forward pg
  pg: {host: prod, remote: 5432, local: 15432, autostart: true}
  web: {host: prod, remote: 8080, local: 3000, reverse: true}
```

Authentication order: ssh-agent, `identity`, keys from ssh_config, then
`password`. Host keys are checked strictly against `known_hosts`; record an
unknown key explicitly:

```sh
ssh-mcp trust prod
```

### Passwords and passphrases

The config never holds plaintext secrets. `password` (and `passphrase`, for an
encrypted `identity`) are references:

| Reference | Source |
|---|---|
| `keyring` | OS keychain of the server machine (service `ssh-mcp`, account `<alias>/password` or `<alias>/passphrase`) |
| `env:NAME` | environment variable of the server process |
| `file:/path` | file contents (trailing newline trimmed; keep it `0600`) |

### Managing hosts at runtime

```sh
ssh-mcp host add prod root@203.0.113.10 --identity ~/.ssh/id_ed25519 --trust
ssh-mcp host add legacy deploy@198.51.100.7:2222 --password       # prompts (hidden), stores in the keyring
ssh-mcp host add db 10.0.0.9 --user postgres --password-ref env:DB_PW --mode readonly
echo "$PW" | ssh-mcp host add vm vm.local --password              # one line from a pipe
ssh-mcp host add scratch 10.1.1.1 --temporary                     # not written to the config file
ssh-mcp host rm legacy [--keep-secrets]
ssh-mcp host list                                                 # same as `ssh-mcp hosts`
```

Hosts are usable immediately and saved to the config file in place (comments
are kept). `--trust` records the host key (TOFU) and prints its fingerprint;
verify it out of band. `--replace` overwrites an existing alias; `rm` closes
the host's sessions and deletes its keyring secrets unless `--keep-secrets`.

With `agents.manage_hosts: true` MCP clients also get a `host` tool. Agents
are restricted: secrets only as references (`env:`/`file:`/`keyring`, never
inline), `mode`/`max_mode` capped at `agents.max_mode` (default `standard`;
`full` only if you raise it), hosts they add are marked `origin: agent`, and
they cannot replace or remove hosts defined by you. Tokens restricted to
specific `hosts` cannot manage hosts at all.

> **Security note:** `--password`/`--passphrase` values travel from the CLI to
> the server in the request body. That is loopback by default; for a remote
> server use TLS (`http.tls_cert`/`tls_key`) and a token. The values are put
> in the server's keyring and never logged or returned.

Tokens file (YAML list), used when the server listens on a non-loopback
address:

```yaml
- {token: "…", namespace: agent1, hosts: [prod], max_mode: readonly}
```

## Run the server

```sh
ssh-mcp serve                 # foreground
ssh-mcp serve --detach        # background, logs to ~/.local/state/ssh-mcp/server.log
```

The CLI starts a local server automatically when none is running
(disable with `--no-autostart` or `SSH_MCP_NO_AUTOSTART=1`).

### Connect an MCP client

The MCP endpoint is `http://127.0.0.1:7422/mcp` (Streamable HTTP).

Claude Code:

```sh
claude mcp add --transport http ssh-mcp http://127.0.0.1:7422/mcp
```

Generic client config:

```json
{ "mcpServers": { "ssh-mcp": { "type": "http", "url": "http://127.0.0.1:7422/mcp" } } }
```

Tools: `run`, `output`, `job`, `fs`, `overview`, `session`, `policy`, `wait`,
`logs`, plus `host` when `agents.manage_hosts` is on. Resources: `sshmcp://hosts`, `sshmcp://sessions`,
`sshmcp://output/{id}`.

### Agent skill

[SKILL.md](SKILL.md) is a short guide for agents covering the tools, CLI,
modes and recipes. Install it as a skill (for example
`~/.claude/skills/ssh-mcp/SKILL.md`) or reference it from your agent
instructions.

## CLI

Global flags: `--url` (`$SSH_MCP_URL`), `--token` (`$SSH_MCP_TOKEN`),
`--session/-s` (`$SSH_MCP_SESSION`), `--json`, `--no-autostart`. Flags may
appear before or after positional arguments. Exit codes: `0` ok, `1` a
command failed or was denied, `2` usage or transport error.

```sh
ssh-mcp hosts                                    # or: ssh-mcp host list
ssh-mcp host add prod root@203.0.113.10 --trust  # see "Managing hosts at runtime"
ssh-mcp overview prod

# batch; cwd persists in the host's default session
ssh-mcp run prod 'cd /var/log' 'ls -la' 'df -h /'
ssh-mcp run prod -p 'systemctl is-active nginx' 'ss -tlnp' 'docker ps'
ssh-mcp run prod --ro 'journalctl -u nginx -n 50'
ssh-mcp run prod 'rm -rf /srv/old' --yes        # confirm a denylisted command

# explicit sessions
ssh-mcp session open prod --ro                  # → opened s3k7qa2 prod readonly
ssh-mcp run -s s3k7qa2 'cat /etc/os-release'
ssh-mcp session set s3k7qa2 --standard --cwd /srv/app --env RAILS_ENV=production
ssh-mcp sessions
ssh-mcp session close s3k7qa2

# stored output
ssh-mcp out o12 --grep 'error' -C 2
ssh-mcp out o12 --lines 100-160

# background jobs
ssh-mcp run prod --bg 'apt-get update'
ssh-mcp jobs
ssh-mcp job j1 read
ssh-mcp job j1 wait -t 5m

# logs, wait, files
ssh-mcp logs prod --unit nginx --since 1h --level warn
ssh-mcp logs prod --file /var/log/nginx/access.log --new
ssh-mcp wait prod --port 8080 --http http://127.0.0.1:8080/health --status 200 --timeout 2m
ssh-mcp fs prod read /etc/nginx/nginx.conf --lines 1-40
ssh-mcp fs prod patch /etc/nginx/nginx.conf --old 'worker_processes 1;' --new 'worker_processes auto;'
echo 'hello' | ssh-mcp fs prod write /srv/app/NOTE --mode 0644

# copy files (local paths are on the server machine; relative = current dir)
ssh-mcp cp ./dist.tar.gz prod:/tmp/
ssh-mcp cp -r prod:/etc/nginx ./nginx-backup

# port forwards: stay up and reconnect until closed
ssh-mcp forward prod 5432                 # 127.0.0.1:5432 → prod localhost:5432
ssh-mcp forward prod 8443:grafana:3000    # 127.0.0.1:8443 → grafana:3000 as seen from prod
ssh-mcp forward prod -R 9000:3000         # prod localhost:9000 → 127.0.0.1:3000 here
ssh-mcp forward pg                        # a preset from the config
ssh-mcp forward list                      # f1 pg prod L 127.0.0.1:15432 → localhost:5432 up 2h · conns 1 (14 total) · tx 3.1K rx 120.4K
ssh-mcp forward close f1                  # or: close all

# policy
ssh-mcp policy check 'find / -name "*.log" -delete' --mode readonly
ssh-mcp policy show network
```

Example result:

```
prod s3k7qa2 cwd=/var/log [~tok 106]
[1 cd /var/log] ok
[2 systemctl is-active nginx] ok
active
[3 ss -tlnp] ok
local process
0.0.0.0:22 sshd
0.0.0.0:80 nginx×5
0.0.0.0:443 nginx×5
[4 false] exit=1
```

## Storage and cleanup

- Local: `<storage.dir>/ssh-mcp-<sid>/` holds stored outputs; deleted when
  the session closes or idles out, capped globally at `max_size` (oldest
  outputs are evicted first). Stale directories of dead servers are removed
  on startup.
- Remote: `/tmp/ssh-mcp-<sid>/` only for background jobs in `standard` mode;
  removed on session close, stale ones after 24h.

## Development

```sh
make test     # unit + integration tests (in-process SSH server emulator)
make race     # vet + race detector
make fuzz     # FUZZTIME=2m make fuzz
make lint     # golangci-lint
make e2e-mock # the real binary (server, CLI, MCP) against the SSH emulator; no docker
make e2e      # docker: ubuntu sshd + bwrap, drives the real binary
SSH_MCP_E2E_POLICY=1 make e2e   # include readonly policy cases
```

See [AGENTS.md](AGENTS.md) for the code map and conventions, and
[docs/design.md](docs/design.md) for the full design.
