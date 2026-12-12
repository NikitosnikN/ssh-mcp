# ssh-mcp — Design

> Status: **implemented (v1)** · Originally the project proposal (Draft v3, 2026-12-06) · Go 1.27 · `github.com/NikitosnikN/ssh-mcp`
>
> Decisions on the open questions from v1 are recorded in §14.

## 1. Problem

Today the agent works with a server through the shell tool by running `ssh -i key root@host '<cmd>'` for every check. This is expensive and awkward:

| Problem | Consequence |
|---|---|
| A new TCP+SSH handshake for every command | 0.3–1.5 s of latency, extra load on sshd, noise in `auth.log` |
| No state between calls | `cd`, `export`, `source venv` are lost; the agent repeats them in every command |
| One command = one tool call = one reasoning cycle | 10 server health checks = 10 model rounds |
| Raw output goes into the context in full | `journalctl`, `docker logs`, `apt` with progress bars, ANSI colors, space-aligned tables |
| No security policy | an agent with `root@` can run anything; read-only is "by agreement" |
| Boilerplate in every call | `-i ~/.ssh/... -o BatchMode=yes -o ConnectTimeout=...` is repeated dozens of times |

**Goal:** a single Go binary, `ssh-mcp`, that keeps long-lived SSH sessions, runs commands in batches, supports a strict read-only mode, and returns the smallest token-wise result the agent actually needs.

## 2. Goals and non-goals

**Goals**
1. One server, two interfaces to it: **MCP Streamable HTTP** (for agents with MCP) and a **CLI client** `ssh-mcp` that talks to the same server over HTTP (for humans and agents without MCP).
2. Long-lived sessions: a reused SSH connection, preserved `cwd`/`env`, an optional real persistent shell.
3. Batch: sequential / parallel, `fail_fast` / `continue`, preflight of the whole batch before execution.
4. Read-only mode based on shell AST parsing + a command allowlist with per-command argument rules.
5. Token savings as a first-class requirement (section 7).
6. Security: keys never pass through the model, strict host key checking, audit log.

**Non-goals (v1)**
- Interactive TUI programs (`vim`, `htop`, `less`) — rejected.
- Replacing Ansible/Terraform. Idempotency and rollbacks are the agent's responsibility (see §5.3 on "atomicity").
- Windows hosts.
- Fan-out: a single `run` call works with exactly one host. Multiple hosts — multiple sessions.
- MCP stdio transport (can be added later; the core does not depend on it).

## 3. Architecture

```
             ┌──────────── ssh-mcp serve (HTTP) ───────────────┐
 MCP client ─┤ POST /mcp  (Streamable HTTP) ─► mcp/ ─┐         │
 ssh-mcp CLI ┤ POST /api/v1/* (REST, JSON)  ─► api/ ─┤         │
             │                                      ▼         │
             │                         core engine             │
             │  ┌──────────┐ ┌─────────┐ ┌────────┐ ┌───────┐ │
             │  │ sessions │ │ executor│ │ policy │ │output │ │
             │  │ + sshpool│ │ batch/  │ │ sh AST │ │store/ │ │
             │  │          │ │ jobs    │ │allowlst│ │shaping│ │
             │  └────┬─────┘ └─────────┘ └────────┘ └───────┘ │
             │       │   facts/ (overview)   audit/  config/   │
             └───────┼─────────────────────────────────────────┘
                     ▼ 1 TCP connection, N SSH channels
                  remote host(s)
```

Key principle: **transports are thin**. MCP handlers and REST endpoints call the same `core` functions; MCP tool schemas, REST requests, and CLI flags are all built from the same Go structs. The result for MCP and for the CLI is the same compact text (§7.3); the CLI additionally supports `--json`.

### 3.1 Run modes

One binary, two roles:

```bash
# server: holds SSH connections and sessions
ssh-mcp serve                                  # 127.0.0.1:7422, /mcp + /api/v1
ssh-mcp serve --listen 0.0.0.0:7422 --tls-cert … --tls-key …

# client: thin HTTP wrapper over /api/v1
ssh-mcp run prod 'df -h /' 'free -m' -p        # batch, parallel
ssh-mcp run prod --ro 'journalctl -u nginx -n 50'
ssh-mcp overview prod
ssh-mcp out o12 --grep 'error|fail'
ssh-mcp job j3 read
ssh-mcp sessions | ssh-mcp session close s1
ssh-mcp policy check 'find / -delete'
```

**Why the CLI is a client rather than a standalone process:** the CLI lives for milliseconds, while a session must live for minutes. So state (connections, sessions, outputs, jobs) lives only in the server, and the CLI is stateless. The client takes the address and token from `SSH_MCP_URL`/`SSH_MCP_TOKEN` or `~/.config/ssh-mcp/client.yaml`. If the server on `127.0.0.1` does not respond, the CLI can start it in the background (`ssh-mcp serve --detach`); this is the default for a local address and is disabled with `--no-autostart`.

Current session for the CLI: `ssh-mcp run prod …` uses the host's default session (§4.1); an explicit one is selected with `-s s1` or `SSH_MCP_SESSION=s1`, so an agent in a shell can work "inside" a single session.

### 3.2 Package layout

Go module path: `github.com/belikewater/ssh-mcp`.

```
ssh-mcp/
  cmd/ssh-mcp/main.go
  internal/
    config/     YAML config + ~/.ssh/config parsing (Host, HostName, User, IdentityFile, ProxyJump, Port)
    sshpool/    connections, keepalive, reconnect, channel semaphore, ProxyJump
    session/    session state: cwd, env, mode, shell channel, TTL
    exec/       runner, batch scheduler, background jobs
    policy/     bash parsing (mvdan.cc/sh), allowlist, profiles, explain
    output/     output ring store, shaping, truncation, diff, secret redaction
    facts/      overview collectors and parsers for popular commands
    logpat/     log level detection, token masking, template clustering and rendering (pure)
    sftpfs/     file read/write over SFTP
    mcp/        tool definitions and handlers
    api/        REST /api/v1 for the CLI
    server/     HTTP server: /mcp and /api/v1 routing, auth, TLS, /healthz, /metrics
    client/     HTTP client and CLI commands
    audit/      JSONL log of all actions
```

### 3.3 Dependencies

| Purpose | Library |
|---|---|
| SSH | `golang.org/x/crypto/ssh`, `.../ssh/agent`, `.../ssh/knownhosts` |
| SFTP | `github.com/pkg/sftp` |
| MCP | `github.com/modelcontextprotocol/go-sdk` (official SDK; Streamable HTTP handler) |
| Shell parsing | `mvdan.cc/sh/v3/syntax` |
| Server-side jq filters | `github.com/itchyny/gojq` (no dependency on `jq` on the host) |
| ssh_config | `github.com/kevinburke/ssh_config` |
| CLI | stdlib `flag` with manual subcommand dispatch (as in `compress-video`) |

## 4. Sessions

### 4.1 Model

- **Connection** — one SSH connection to `(user, host, port)`. Shared by all sessions to that host. Keepalive (`keepalive@openssh.com` every 15 s), automatic reconnect with backoff, transparent to the agent (the result will carry a `reconnected` marker).
- **Session** — a logical context on top of a connection: `id`, `host alias`, `cwd`, `env`, `mode` (`standard` by default, `readonly` at the agent's choice, §6.1), `idle_ttl` (30 min by default), a local output directory (§7.5). Sessions live on the server side and are **not tied to the client's MCP session** — they survive client reconnects.
- **Implicit session:** if the agent passes `host: "prod"` without `session`, the host's default session is used (created on first access). In 90% of cases the agent does not need to call `connect` explicitly.

### 4.2 Two execution methods

**A. `exec` (default)** — each command runs in its own SSH channel on the shared connection. Isolated, parallelizable, clean exit codes, and separate stdout/stderr. State is emulated by the server:

```bash
# what actually goes into the channel
cd -- '/srv/app' 2>/dev/null || exit 201
export FOO='bar'
<agent command>
__rc=$?; printf '\036SSHMCP %s\036' "$PWD" >&2; exit $__rc
```

The trailer is stripped from stderr by the parser and updates `session.cwd`. This way `cd /var/log` in one command affects the following ones, and `export` via the `env` parameter or the `session_set` tool is persisted in the session.

**B. `shell` (optional, session `mode: "shell"`)** — a real long-lived `bash --noprofile --norc -s` in a single channel without a PTY. Needed for `source venv/bin/activate`, functions, `set -e`, etc. Framing protocol:

```bash
{ <command>
} </dev/null
printf '\036%s %d\036\n' "$NONCE" $?          # end marker in stdout
printf '\036%s\036\n' "$NONCE" >&2            # end marker in stderr
```

Limitations: commands in a shell session are sequential only; timeouts are implemented through a second exec channel (`pkill -TERM -P <shell $$>`, then `KILL`); if the shell breaks (e.g. the agent ran `exit`), the session is recreated with `cwd`/`env` restored.

### 4.3 Channel limits

`sshd` defaults to `MaxSessions 10` per connection. `sshpool` keeps a per-connection channel semaphore and, when channels run out, opens an additional connection (up to `max_conns_per_host`, 3 by default).

## 5. Execution and batch

### 5.1 A single `run` tool

A single command and a batch use the same call, to avoid multiplying tools (every tool schema costs tokens on every step):

```jsonc
{
  "host": "prod",                     // or "session": "s1"
  "cmds": ["df -h /", "free -m", "systemctl --failed --no-legend"],
  "parallel": true,                   // default false
  "on_error": "continue",             // "continue" | "fail_fast"
  "timeout": "30s",                   // per command; there is also total_timeout
  "cwd": "/srv/app",                  // override for this call
  "max_lines": 40,                    // shaping, see §7
  "quiet": false,                     // output only for failed commands
  "expect": {"exit": 0}               // assertions, see §7
}
```

A `cmds` element can be a string or an object `{"cmd": "...", "expect": {...}, "jq": ".[].Name", "timeout": "5s", "id": "disk"}`.

### 5.2 Batch semantics

| `parallel` | `on_error` | Behavior |
|---|---|---|
| false | `fail_fast` | in order; first error → the rest are `skipped` |
| false | `continue` | in order, all commands run |
| true | `fail_fast` | concurrently (≤ `max_parallel`); first error → the rest are cancelled (`SIGTERM` into channels), status `cancelled` |
| true | `continue` | concurrently, wait for all |

"Error" = exit ≠ 0, timeout, or a failed `expect`. For known commands there is a table of "normal" codes: `grep`/`rg` exit 1 = "no matches", `diff` exit 1 = "differences found", `systemctl is-active` exit 3 = inactive — these are not errors if the command is under `expect`.

### 5.3 On "atomicity"

True atomicity for arbitrary shell commands is impossible, so v1 honestly provides three layers:

1. **Preflight (all-or-nothing at the policy level):** the whole batch is parsed and checked against policy **before** the first command runs. If even one command is denied, nothing runs.
2. **`fail_fast`** — stop on the first error.
3. **Compensations (v2, saga):** a step may have an `undo`; with `on_error: "rollback"`, already executed steps are rolled back in reverse order using their `undo` commands. Marked as best-effort.

### 5.4 Long-running commands — background jobs

`run` with `background: true` immediately returns a `job_id`. Then the `job` tool: `read` returns **only the output produced since the previous read** (the cursor is kept on the server), `wait` (with a timeout), `kill`. This covers `apt upgrade`, `docker build`, `tail -f`, long migrations — without re-reading output already seen.

How a job survives an SSH connection drop depends on the session mode:

- **standard:** the job is started on the host detached from the channel — `setsid nohup bash -c '<cmd>' >$RT/jobs/j3.out 2>&1; echo $? >$RT/jobs/j3.rc`, where `$RT` is the session's temporary directory on the host (§7.5). A dropped connection or an ssh-mcp restart does not kill the process; after reconnecting, the server resumes reading output from the saved offset.
- **readonly:** nothing is written on the host; the job lives in the SSH channel and its output is streamed directly to local storage. If the connection drops, the job is marked `lost`; this is the deliberate price of the "touch nothing" mode.

### 5.5 Waiting for a condition — `wait`

Agents otherwise wait with repeated `sleep N; check` calls, and every round-trip costs tokens. `wait` blocks inside **one** call until a condition holds on the host or a timeout passes (default 60s, max 15m; check interval default 1s, min 200ms):

```json
{"for": [{"port": 8080}, {"http": "http://127.0.0.1:8080/health", "status": 200}], "timeout": "2m"}
```

- **Conditions** (`for[]`, each sets exactly one kind): `port` (listening on the host), `tcp` (`host:port` reachable from the host), `http` (URL fetched from the host with curl; `status`, default any 2xx/3xx; `contains` on the body), `service` (`systemctl is-active` equals `state`, default `active`), `file` (exists), `log` / `unit` (a line matching `pattern`, an ERE, **written after the wait started**: the engine records the file size or journal cursor first), `cmd` (exits 0; optional `contains` on stdout), `job` (a background job has finished), `process` (`pgrep -f`). `absent: true` inverts `port`, `tcp`, `file` and `process`. All must hold, or one of them with `any: true`.
- **Execution:** all conditions except `job` are checked by one generated POSIX sh script that loops on the host over a single SSH channel, so there are no client-side polling round-trips. `job` conditions are watched in the engine and run in parallel with the script. Cancelling the call kills the remote script like any other command. The script runs in the session cwd/env.
- **Policy:** the generated script is internal and bypasses the guard, but every user-supplied `cmd` goes through the guard in the session's mode first. A denial ends the call before anything runs; a confirmation request counts as a denial because `wait` cannot ask. In `readonly`, the built-in kinds are allowed and run under the same bwrap wrapper as `run`.
- **Result:** one line per condition plus a summary, e.g. `wait ok 12.4s (all)` / `✓ port 8080` / `✓ http://127.0.0.1:8080/health 200`. On timeout: `wait timeout 60s (all): 1/2 met` and the unmet lines show the last observed value (`✗ service nginx: activating`); the call is `failed` (CLI exit 1). A `log` / `unit` match includes the matching line. Structured data is in `Response.Data`. Audited as action `wait`.

## 6. Policies and read-only mode

### 6.1 Modes

| Mode | What is allowed |
|---|---|
| `standard` (**default**) | everything except a denylist of catastrophic patterns (§6.5); those require confirmation via MCP elicitation (or `--yes` in the CLI) |
| `readonly` | only the allowlist (§6.3) with argument checks; SFTP read-only; nothing is created on the host, not even the session temp directory |
| `full` | everything without confirmation; audit only. Can only be enabled in the host config |

**Who chooses the mode.** A new session opens in `standard`. The agent decides on its own to switch to `readonly`:

- for the whole session: `session open {host, mode: "readonly"}` or `session set {mode: "readonly"}`; in the CLI — `ssh-mcp session open prod --ro`;
- for a single call: `run {…, readonly: true}` / `ssh-mcp run --ro …` — handy for "look around first" in a regular session.

Switching a `readonly` session back to `standard` is allowed for the agent via an explicit `session set {mode: "standard"}` (this is recorded in the audit log). The operator can pin a per-host ceiling in the config: `max_mode: readonly` — then the agent cannot go higher — while `mode: readonly` makes read-only the default mode for a specific host (e.g. production).

**sudo.** Decision: in `readonly`, `sudo -n <command>` is allowed if `<command>` itself passes the allowlist (needed for `smartctl`, `journalctl`, `iptables -L` as a non-root user). Forbidden: `sudo -s/-i/-e/-u` with a shell, `sudoedit`, and any command that would be rejected without `sudo`. `-n` is added automatically so sudo never hangs waiting for a password.

### 6.2 How a command is checked

1. The command is parsed into an AST via `mvdan.cc/sh/v3/syntax` (bash dialect). Parse error → denied.
2. AST walk:
   - **Forbidden in readonly:** write redirects to files (`>`, `>>`, `>|`, `<>`, `&>`) except `/dev/null` and descriptors (`2>&1`); here-docs into commands that do not take stdin as data; `eval`, `exec`, `source`/`.`, `trap`, `alias`, `function` defs; assignments to `PATH`/`LD_PRELOAD`/`LD_LIBRARY_PATH`/`BASH_ENV`/`PROMPT_COMMAND`; background `&`; `coproc`.
   - **Allowed:** pipes, `&&`, `||`, `;`, subshells `( )`, `$(...)` and `<(...)` — **provided their contents are checked recursively**.
   - For each simple command: the name (basename; no `./x` and no absolute paths outside `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`) is looked up in the allowlist, then the arguments are checked against the command's rule.
3. **Wrappers are unwrapped recursively:** `sudo -n`, `env`, `timeout`, `nice`, `ionice`, `nohup`*, `stdbuf`, `xargs` (the target command is checked as a regular one), `watch -n N -g`* (*rejected in readonly because they are unbounded/background, except for explicit cases).
4. Result — `allow` / `deny{reason, suggestion}`. Denials are compact: `denied: sed -i writes files; use sed without -i or fs_patch in standard mode`.

The `policy check '<cmd>'` tool/CLI command explains the decision without executing anything.

### 6.3 Allowlist (v1, loaded from embedded YAML, user-extensible)

Rule notation: `*` — any arguments; `sub:` — allowed subcommands; `deny:` — forbidden flags/substrings.

**Files and text**
- `ls, stat, file, tree, realpath, readlink, basename, dirname, pwd, du, df, wc, md5sum, sha1sum, sha256sum, sha512sum, b2sum, cksum` — `*`
- `cat, tac, head, tail, nl, less→deny, more→deny, strings, od, xxd -r→deny, hexdump` — `*` (`tail -f/-F` only with `timeout` or in `background`)
- `grep, egrep, fgrep, zgrep, rg, ag, ack` — `*`, deny: `rg --pre`
- `sort` (deny `-o`), `uniq` (deny an output file as the 2nd argument), `cut, tr, column, paste, join, fold, fmt, expand, unexpand, rev, comm, diff, cmp, sdiff`
- `find` — deny: `-delete, -exec, -execdir, -ok, -okdir, -fprint*, -fls`
- `sed` — deny: `-i`, `--in-place`, script commands `w`, `W`, `e`, flags `s///w`, `s///e`
- `awk/gawk/mawk` — allowed if the program contains no `system(`, `|`, `>`/`>>` in print, `getline <` commands, or `ENVIRON` manipulation; when gawk is available, `--sandbox` is added
- `jq, yq, xmllint --xpath, base64, base32` — `*` (`yq -i` deny)
- `zcat, xzcat, bzcat, zstdcat, lz4cat, gzip -l/-t/-c -d, tar -t, unzip -l/-Z, 7z l` — listing/stdout only
- `locate, which, type, whereis, command -v, getconf, test, [, true, false, echo, printf, seq, date, sleep (≤ 30s), expr, bc`

**System**
- `uname, hostname, hostnamectl (sub: status), uptime, whoami, id, groups, w, who, last, lastb, lastlog, faillog, users, tty, nproc, arch, lsb_release, timedatectl (sub: status, show), localectl (sub: status)`
- `ps, pgrep, pidof, top -b -n1, free, vmstat, iostat, mpstat, pidstat, sar, uptime, dmesg (deny: -c, -C, -D, -E, -n), lscpu, lsmem, lsblk, lspci, lsusb, lsmod, lsof, lsns, lslocks, ipcs, sensors, dmidecode, numactl -H, ulimit, getent, env/printenv (output goes through secret redaction)`
- `cat /proc/*, /sys/*` — via the general `cat` rule

**Services and logs**
- `systemctl` — sub: `status, show, cat, list-units, list-unit-files, list-timers, list-sockets, list-dependencies, is-active, is-enabled, is-failed, is-system-running, get-default`
- `journalctl` — deny: `--vacuum-*, --rotate, --flush, --relinquish-var, --sync, --setup-keys, -f` (outside background)
- `service --status-all`, `service X status`, `loginctl (sub: list-*, show-*, session-status, user-status)`, `systemd-analyze (sub: blame, critical-chain, time, verify)`
- `crontab -l`, `atq`, `logrotate -d`

**Network**
- `ip` — sub: `addr|a, link|l, route|r, neigh|n, rule, -s, -br, -j` + only `show/list/get`; deny: `add, del, delete, set, flush, change, replace`
- `ss, netstat, ifconfig (without modifying arguments), route -n, arp -n, ethtool (without -s/-K/-G), iwconfig, nmcli (sub: general, device status/show, connection show)`
- `ping (requires -c ≤ 10), ping6, traceroute, tracepath, mtr (requires -r -c), dig, nslookup, host, resolvectl (sub: status, query, statistics), getent hosts`
- `iptables/ip6tables` — only `-L, -S, -n, -v, --line-numbers, -t`; `iptables-save`; `nft list *`; `ufw status*`; `firewall-cmd --list-*, --get-*, --state`
- `curl/wget` — **allowed**, any URLs and methods (healthchecks, local APIs, external requests). Only flags that write or read files on the host are forbidden: `curl -o/-O/--output*/-D <file>/-c <cookiejar>/--create-dirs/-T/--upload-file/-K/--config`, `-d @file`, `--data-binary @file`, `-F name=@file`; `wget` is allowed only with `-O -`/`-qO-` or `--spider`. Stdout output can be piped (`curl -s … | jq`)

**Packages**
- `dpkg (-l, -L, -S, -s, --get-selections, --print-architecture), dpkg-query, apt list, apt-cache (policy, show, depends, rdepends, search, madison), apt-mark showmanual/showhold`
- `rpm -q*, dnf/yum (list, info, repolist, history list/info, check-update), apk (info, list), pacman -Q*, snap (list, info, services), flatpak list`
- `pip/pip3 (list, show, freeze), npm (ls, view, outdated), go version/env/list`

**Containers and orchestration**
- `docker/podman` — sub: `ps, images, logs (no -f outside background), inspect, stats --no-stream, top, port, diff, history, version, info, events --until, network ls/inspect, volume ls/inspect, system df, compose (ps, ls, logs, config, images, top, version)`
- `kubectl` — sub: `get, describe, logs, top, explain, version, api-resources, api-versions, cluster-info, config (view --minify, get-contexts, current-context), auth can-i, events`; deny: `get secret(s)` (configurable)
- `crictl (ps, pods, images, logs, inspect*, stats), ctr (containers ls, images ls), helm (list, status, get, history, show, version)`

**Disks / RAID / FS**
- `mount (no arguments), findmnt, blkid, lsblk, df, du, fdisk -l, parted -l, sfdisk -l, mdadm (--detail, --examine, --query), cat /proc/mdstat, smartctl (-a, -H, -i, -x, -A, -l), nvme (list, smart-log, id-ctrl, error-log), hdparm -I, lvs, vgs, pvs, lvdisplay, vgdisplay, pvdisplay, zpool (status, list, iostat, history), zfs (list, get), btrfs (filesystem show/df/usage, subvolume list, device stats), xfs_info, tune2fs -l, dumpe2fs -h, quota, repquota`

**VCS and misc**
- `git` — sub: `status, log, diff, show, branch (no -d/-D/-m), tag -l, remote -v, rev-parse, ls-files, ls-tree, blame, describe, shortlog, reflog, config --get/--list, stash list, worktree list`
- `openssl` — `x509 -noout, s_client -connect (with `</dev/null`), version, ciphers`; `ssh-keygen -l, -F`; `sshd -T`; `nginx -t, -T`; `apachectl -S, configtest`; `php -v/-m`; `node -v`; `python3 -V`

**Sensitive paths** (read denied even in readonly, configurable): `/etc/shadow, /etc/gshadow, **/.ssh/id_*, **/*.pem` containing a private key, `/root/.bash_history`, `**/.env` (behind a flag). Checked against command arguments and SFTP paths; there is no full guarantee against bypasses via `$(…)`/globs — see §6.4.

### 6.4 Being honest about security boundaries

AST+allowlist is a **guardrail against agent mistakes**, not a sandbox: globbing, symlinks, and side effects of "read-only" utilities remain. That is why `readonly` uses two layers.

#### Layer 1 — bwrap, if available on the host (automatic)

The first time a session switches to `readonly`, ssh-mcp probes the host once and caches the result for the lifetime of the connection:

```bash
command -v bwrap && bwrap --ro-bind / / --dev /dev --proc /proc true
```

The probe actually runs bwrap rather than just looking for the binary: on Ubuntu 24.04+ AppArmor may forbid user namespaces for regular users, in which case bwrap is present but does not work. This does not affect root.

If the probe succeeds, every readonly command runs like this:

```bash
bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /dev/shm \
      $([ -d /run/user ] && echo --tmpfs /run/user) \
      --setenv TMPDIR /dev/shm --die-with-parent -- bash -c '<cd + command>'
```

- The entire filesystem is mounted read-only at the kernel level. Any write (via a redirect, `sed -i`, a workaround through `$(…)`, a symlink, or an unknown utility) fails with `Read-only file system`.
- `/tmp` stays visible (read-only), so files there can be inspected. Scratch space is a private, throwaway `/dev/shm` exported as `$TMPDIR`, so utilities that need temp files (`sort` on large data, `git`) keep working and nothing is left on the host.
- `/run/user` (user runtime sockets) is hidden behind a tmpfs when it exists; bwrap cannot create mount points on the read-only root, so it is skipped otherwise.
- Networking is not disabled: `curl`, `dig`, `ping` must work.

#### Layer 2 — AST + allowlist (always)

Syntax parsing and the allowlist (§6.2–6.3) **always** apply, with or without bwrap. bwrap protects only the filesystem; it does not stop actions via sockets and signals: `systemctl stop`, `docker rm`, `kill`, `kubectl delete`, `iptables -F`, `curl -X DELETE` against a local API. Only the allowlist blocks those.

When bwrap is active, file-write checks become redundant, so the policy is relaxed: `>` redirects and flags such as `sort -o` or `curl -o` are allowed (the kernel will refuse the write anyway, and `$TMPDIR` is writable). Subcommand rules (`systemctl`, `docker`, `ip`, `kubectl`) apply as usual.

#### Without bwrap

Only layer 2 runs, in its strict form: file writes are forbidden at the parsing level, as described in §6.2–6.3. The agent is told about this in one word when a readonly session is opened and in `overview`:

```
guard: readonly ast+bwrap     # both layers
guard: readonly ast           # bwrap missing or not working
```

Config: `readonly.sandbox: auto` (default — bwrap if it works), `bwrap` (refuse readonly without bwrap), `none` (AST only). For production, a separate remote user without write permissions plus targeted sudo rules is additionally recommended — this is outside ssh-mcp, but ssh-mcp is compatible with it.

### 6.5 Denylist for `standard`

These require confirmation (verdict `confirm`, never `deny`; MCP elicitation, or over HTTP without elicitation support — a denial with a `confirm_token` that the agent passes back on retry). The check is AST-based (`internal/policy/denylist*.go`): it covers pipelines, lists, subshells, `$(...)`, `bash -c '...'`/`sh -c`/`su -c`/`eval` with a literal string (re-parsed), and the wrappers `sudo`/`doas`/`env`/`timeout`/`nice`/`ionice`/`nohup`/`stdbuf`/`xargs`/`command`/`exec`/`time`/`watch`. The first hit wins; rule id `standard:<cmd>:<rule>`. Sensitive paths (§6.2, `deny_paths`) are checked first and still deny. Run-time values (`$VAR`, `$(...)`) in a destructive position fail towards confirmation.

| Area | Confirm |
|---|---|
| `rm` | `-r/-R/--recursive` on `/`, an absolute path of depth ≤ 2 (`/etc`, `/var/lib`, `/home/x`; `/tmp/x` is exempt), `~`, `$HOME`, `.`, `..`, `*`, `./*`, `.*`, or a glob at depth ≤ 2 (`/var/*`); a dynamic path of depth ≤ 3; `--no-preserve-root`; any `rm` of `/etc/passwd`, `shadow`, `sudoers`, `fstab`, `/boot/*`. Not: `rm -rf build/`, `./node_modules`, `/var/tmp/x/y` |
| Disks | `mkfs*`, `mke2fs`, `dd of=/dev/*` (not null/zero/shm) or `of=$VAR`, `wipefs -a/-o`, `shred`, `blkdiscard`, `fdisk/sfdisk/gdisk/sgdisk/cfdisk/parted` unless list-only (`-l`, `print`, `-p`), `mdadm --stop/--remove/--fail/--zero-superblock/--create`, `pvremove/vgremove/lvremove`, `zpool|zfs destroy`, `cryptsetup luksFormat/erase/...` |
| Power | `shutdown`, `reboot`, `poweroff`, `halt`, `init 0\|6`, `systemctl reboot\|poweroff\|halt\|kexec\|isolate rescue\|emergency` (`shutdown -c` is fine) |
| Lock-out | `systemctl stop\|disable\|mask\|kill` and `service X stop` for `ssh`, `sshd`, `ssh.socket`, `networking`, `NetworkManager`, `systemd-networkd`, `network*`. **`restart`/`reload` are allowed** |
| Firewall | `iptables`/`ip6tables` `-F/--flush/-X`, `-P` with `DROP`/`REJECT`, `iptables-restore` without `--noflush`; `nft flush ruleset`; `ufw disable\|reset\|default deny`; `firewall-cmd --panic-on` |
| Permissions | `chmod/chown/chgrp -R` on `/` or a depth-1 path (`/etc`, `/usr`, `/var`, `/boot`, `/home`, `/root`), or a dynamic path |
| Accounts | `userdel`, `deluser`, `groupdel`, `passwd` (any form), `usermod -L/-e`, `crontab -r` |
| Docker/Podman | `system prune` (any flags), `volume prune`, `volume rm`, `compose down -v`, `rm -f`/`kill`/`stop`/`rmi -f` with a run-time list (`$(docker ps -aq)`). Not: `docker rm abc`, `image/container prune` |
| kubectl | `delete` with `--all`, `-A`/`--all-namespaces`, or of `namespace/ns`, `pv`, `pvc`, `node`, `crd`; `drain`. (Protected-namespace list from config: later) |
| Git | `push --force/-f/+ref`, `reset --hard`, `clean -f` (incl. `-fd`, `-fdx`; not with `-n`). **`--force-with-lease` is allowed** |
| Overwrites | `truncate -s 0` on files under `/etc`, `/boot`, `/var/log`; a truncating redirect (`>`, `>|`, `&>`, `tee` without `-a`) onto `/etc`, `/boot`, `/usr`; any write to `/proc/sysrq-trigger` or a block device; `mv`/`cp` onto `/etc/passwd`, `shadow`, `sudoers`, `fstab`, `/boot/*`, and `mv` of those away |
| Kernel | `sysctl -w kernel.*` (or `kernel.x=v`), `kill`/`kill -9` of pid `1` or `-1`, `killall5`. **`pkill`/`killall` are not covered** |

## 7. Token savings

Tokens are spent in three places: **tool schemas** (every step), **calls** (arguments the model writes), and **results**. Results are the largest item, but the rest matters too.

### 7.1 Fewer rounds
- **Batch** (§5) — N checks in one tool call and one model reasoning cycle. This is the biggest saving: every model round re-"pays" for the system prompt via the cache and adds reasoning.
- **`overview`** — a ready-made host health snapshot in one call (§7.6).
- **Implicit sessions and aliases:** `host: "prod"` instead of `ssh -i ~/.ssh/key -o BatchMode=yes root@1.2.3.4`.

### 7.2 Small tool surface
No more than ~8 tools with short descriptions (≤ 2 lines). The allowlist is **not** embedded in the description — it is available on demand via `policy`. Target: all schemas together ≤ 1.5k tokens.

### 7.3 Result format — compact text, not JSON
The MCP result is by default a single text block, without duplication in `structuredContent` (the spec recommends duplicating, which doubles the size; enabled with `--structured`).

```
prod s1 cwd=/root
[1 df -h /] ok 0.04s
/dev/md2 1.8T 12G 1.7T 1% /
[2 free -m] ok 0.01s
Mem: 62817 6551 1203 12 55063 55519
[3 systemctl --failed --no-legend] exit=0 0.03s
motd-news.service loaded failed failed Message of the Day
```

Rules: empty stderr is not printed; `exit=0` is written as `ok`; table headers are kept only if `keep_headers` (on by default for `ps/ss/docker ps`, since they lose meaning without them); timing is shown only if > 1 s or explicitly enabled.

### 7.4 Output shaping (server-side, before sending)
1. Strip ANSI escapes and control characters.
2. Collapse `\r` progress bars (`apt`, `docker pull`, `wget`) to the last state of the line.
3. Collapse alignment whitespace in tables (`docker ps`, `ss`, `df`) to a single space/tab — typically −20–40% tokens on tabular output.
4. Deduplicate consecutive identical lines: `... (×42)`; optionally also "nearly identical" lines with numbers/timestamps masked (logs).
5. **Head+tail** truncation: `max_lines`/`max_bytes` (default 60 lines / 8 KB per command, 24 KB per call) → `… 1834 lines omitted [out:o12] …`. The beginning and end are usually more informative than the middle.
6. Secret redaction: private keys, `AKIA…`, `ghp_…`, `xox…`, JWTs, `password=`, values of `*_TOKEN|*_SECRET|*_KEY` in `env` → `«redacted»`. This is both security and savings.

### 7.5 Full output is stored on the server — the model fetches slices
Every result gets an `out:id`; the full output is stored on the ssh-mcp side. The `output` tool:
- `{"id":"o12","grep":"error|fail","context":2}` — grep over the stored output **without re-running** the command;
- `{"id":"o12","lines":"200-260"}` — a slice;
- `{"id":"o12","jq":".[] | select(.State != \"running\") | .Names"}` — jq over JSON output (gojq, locally).

The model sees a short summary and requests exactly what it needs.

#### Where outputs are stored

There are two different "temporary locations", and they should not be mixed up.

**1. Locally, on the ssh-mcp machine — the primary store, one directory per session.** A per-session directory makes sense here, and it mirrors the remote layout:

```
/tmp/ssh-mcp-<sid>/                 # base dir configurable via storage.dir (default /tmp)
  meta.json                         # host, mode, cwd, env, created, last_used
  out/o12.log                       # raw output (stdout+stderr with stream markers)
  out/o12.json                      # exit, duration, command, sizes
  jobs/j3.cursor                    # offset for incremental job read
```

The audit log does not live in `/tmp`: it stays at `~/.local/state/ssh-mcp/audit.jsonl`.

- Small outputs (< 64 KB) are kept in memory and written to disk asynchronously; large ones are streamed straight to a file, with only the head and tail kept in memory for the summary. This way a 200 MB `journalctl` does not eat RAM.
- The directory is deleted on `session close` or when the session's `idle_ttl` expires. In addition, when the total size of all local session directories reaches the global limit (1 GiB by default), the oldest outputs are evicted first. On startup the server removes stale `/tmp/ssh-mcp-*` directories that do not belong to live sessions, unless `persist_sessions` is enabled.
- Permissions are `0700`/`0600`, since outputs may contain secrets; redaction (§7.4) applies to what goes to the model, while the raw files remain available to `output`.
- Benefits: `output grep/jq` works on files without another SSH round-trip; outputs survive client reconnects, and with `persist_sessions: true` also a server restart (the session is restored from `meta.json`, SSH reconnects lazily).

**2. On the remote host — nothing by default, a directory only when needed.** There is no need to store outputs there: every `output` call would then cost an SSH round-trip, and junk would pile up on the host. The session's temporary directory on the host, `$RT=/tmp/ssh-mcp-<sid>` (`mktemp -d`, `0700`), is created lazily and only in `standard`, when it is actually needed:

- background jobs that must survive a connection drop (§5.4);
- `fs write/patch` with atomic writes: write to a temp file in `$RT`, then `mv` (if `$RT` is on the same filesystem; otherwise a temp file next to the target);
- uploading scripts/files for execution.

It is deleted on `session close` and by TTL; on every connection to a host, ssh-mcp removes its own old `/tmp/ssh-mcp-*` directories with an mtime older than 24 h. In `readonly` the directory is never created.

### 7.6 Semantic tools: `overview` and parsers
`overview` gathers everything in a single SSH pass (one compound command, ~50 ms) and returns ~25 lines:

```
host ax52-host13 ubuntu-24.04.5 k6.8.0-151 up 41d load 0.31/0.28/0.25 cpu 16
mem 6.4/61G swap 0/0 · disk / 1%(12G/1.8T) /boot 18%
raid md0 raid1 [UU] md1 raid1 [UU] md2 raid5 [UUU]
failed-units motd-news.service
ports-public 22 sshd · 80,443 nginx
docker 17 running (16 healthy) 0 restarting 0 exited
top-cpu dockerd 3.1% · postgres 2.4% · python 1.9%
updates 2 (security 0) · reboot-required no
guard readonly ast+bwrap
```

Compared with the manual check of this same server earlier in this session: ~12 separate ssh calls and ~6–8k tokens of raw output versus one call and ~0.4k tokens.

Plus built-in compactors for common commands (enabled with `compact: true`, on by default for known commands):
- `ss -tlnp` → `port proto addr process` with deduplication of repeated nginx worker pids;
- `docker ps` → `name status image` (no IDs or long commands);
- `ps aux` → top-N by CPU/MEM with truncated arguments;
- `systemctl status X` → `active since, main pid, memory, last 5 log lines`;
- `df` → without tmpfs/overlay/squashfs by default.

### 7.7 Diffs on repeat
`run` with `since_last: true`: if the same command has already run in the same session, only a unified diff against the previous output is returned (`no changes` — 2 tokens). Ideal for polling statuses/deploys.

### 7.8 Assertions instead of output
`expect: {exit: 0, contains: "active", not_contains: "error", jq: ".ready == true"}` + `quiet: true` → on success returns `ok`, full output only on failure. For a batch of 20 "is everything fine" checks the answer is a single line: `20/20 ok`.

### 7.9 Budget
A per-call `budget_tokens` parameter: the server estimates tokens (≈ bytes/3.5) and distributes the budget proportionally across the batch's commands, truncating the long ones. The result header includes `~tok 840`, so the agent learns to calibrate its requests.

### 7.10 Files without heredocs
The `fs` tool (SFTP): `read` with a line range and line numbers, `stat` on multiple paths, `ls` in a compact format; in standard/full — `write` and `patch` (unified diff or `old/new` replacement as in edit tools). This replaces expensive and fragile `cat <<'EOF' > file` and `sed -i` with escaping.

### 7.11 Logs: clusters instead of lines — `logs`
Raw `journalctl`, `docker logs` and `tail` output is the worst token sink: thousands of lines that differ only in an IP, a port or a timestamp, so neither `dedupe` (adjacent identical lines only) nor head+tail truncation helps — truncation keeps ~60 arbitrary lines and silently drops the rest. The `logs` tool reads one source — `unit` (journald), `file`, `docker` (container) or `journal` (everything); exactly one — and returns **templates with counts**:

```
prod s1 logs unit ssh since 1h level>=info [out:o14]
3412 lines → 8 templates, 40 err (12-06 14:00–14:59)
×40 E sshd: kex_exchange_identification: read: Connection reset by peer  (14:00–14:58)
×116 sshd: Connection closed by <*> user <*> <IP> port <NUM> [preauth]  (14:00–14:59)
×44 sshd: Failed password for invalid user <*> from <IP> port <NUM> ssh2  (14:01–14:59)
E sshd: fatal: Unable to load host key: /etc/ssh/ssh_host_ed25519_key
… 4 more templates (212 lines)
```

- **Pipeline** (package `logpat`, pure, no SSH): split into records (a traceback or an indented/unstamped continuation stays attached to its first line) → detect the level (syslog `<pri>`, journal `PRIORITY`, `ERROR`/`WARN`/… tokens in Python/Go/Java/nginx/glog formats, `level`/`lvl`/`severity` in JSON logs) → strip timestamp/host/`prog[pid]:` → mask variable tokens (`<IP>` v4/v6 with port, `<NUM>`, `<HEX>`, `<UUID>`, `<TS>`, `<DUR>`, `<EMAIL>`, long quoted strings; paths and `eth0`-style names are kept) → group by masked template, then merge templates that differ in a few tokens into `<*>` → render. Redaction runs on every line **before** templates and examples are built.
- **Render:** `×N [level] source: template (first–last)`, sorted by severity then count (or `count` / `time`). A template seen once is printed as its raw line; tracebacks show the first line and the exception line. A header gives totals (`1824 lines → 23 templates, 2 err, 5 warn`); `max_templates` (default 40) and `budget_tokens` add `… K more templates (N lines)`. Access logs template only failing requests by path (`GET /api/v1/orders 502`); 2xx/3xx collapse to `GET <path> 200`.
- **Filters:** `since` (`10m`, `2h`, `1d`, RFC 3339, `boot`), `lines` (scan the last N, default 2000, max 20000), `level` (minimum; lines without a detectable level count as info; journald gets `-p`), `grep` (ERE, applied on the host so it cuts the SSH traffic too).
- **`since_last`:** the server keeps a cursor per session and source (unit/file/container, `grep` and `level` are part of the identity). Journal: `--show-cursor` → `--after-cursor`. File: device:inode and the size up to the last complete line → `tail -c +offset`; a changed inode or a smaller size prints `(rotated)` and reads from the start; a half-written last line waits for the next call. Docker: the last timestamp → `--since`. The first call behaves like a normal one and sets the cursor; with nothing new the answer is `no new lines`.
- **Raw access:** the unclustered text is stored as an output (`[out:oN]`), so `output {id, grep, lines}` retrieves details without another SSH round trip. `raw: true` returns just the shaped tail.
- **Policy:** the read is built by the server, but its simple-command form (`tail -n N -- file`, `journalctl … -u unit`, `docker logs …`) still goes through the guard in the session's mode; a denial returns an error and runs nothing; a confirmation request counts as a denial. In `readonly` the read runs under the same bwrap wrapper as `run`. Audited as action `logs`.
- **Overview:** the `err:` lines of `overview` use the same templates (journal sample of 200 entries, top 3 templates), and sshd pre-auth scanner noise (`kex_exchange_identification`, `Connection reset/closed by … [preauth]`, `Invalid user`, banner exchange) is folded into one `sshd preauth noise ×N` line.
- **Measured** (`go test -v -run TestReductionVsDedupe ./internal/logpat`, tokens ≈ bytes/3.5; synthetic but realistic fixtures): on a 10 000-line mixed host log (sshd scanners, nginx access+error, journal, Python tracebacks) plain dedupe changes nothing (352k → 352k tokens, no adjacent duplicates), while `logs` returns 0.9k tokens for all 10 000 lines — 380× smaller; per source 290× (access) to 2300× (docker JSON). `run` stays small only by truncation (~1.2–2.3k tokens showing ~60 lines of thousands); `logs` is 6–35× smaller than that for single sources and covers every line.

### 7.12 Copying files — `cp`
`core.Engine.Copy` (`cp` tool, `/api/v1/cp`, `ssh-mcp cp`) moves files and trees between the machine running ssh-mcp ("local") and a host over the pooled SFTP client, in either direction (`upload` | `download`); package `transfer`.

- **Destinations** follow scp: an existing directory, or a path ending in `/`, receives the source under its own name; otherwise the path is the new name (its parent must exist). Directories need `recursive`; copying into an existing tree merges into it. Symlinks and special files inside a tree are skipped and listed; a symlink given as the source itself is followed.
- **Plan first.** The whole tree is walked and every source and destination path is checked before anything is written; one denial means nothing is copied. At most `transfer.max_files` (10 000) entries per call.
- **Atomic.** Every file goes to `.<name>.sshmcp-<rand>` next to the target and is renamed into place (posix-rename where the server has it). An existing target keeps its permissions (and owner on the host); a new one gets the source's. Uploads use concurrent SFTP writes, downloads concurrent reads; cancellation closes the file and removes the temp file.
- **Remote policy.** Every remote path goes through the guard as `cat -- <path>` in the session's mode, so sensitive paths are denied as for `fs`; uploads are refused in readonly. Remote paths are relative to the session cwd, `~` is the remote home.
- **Local policy.** The CLI operator is unrestricted (they have a shell here; the CLI makes relative paths absolute). MCP callers and token holders (`restrictedLocal`) must use absolute paths under `transfer.local_roots` (default: home and the temp dir), resolved through symlinks (a path that does not exist yet is resolved through its nearest existing parent), and matching no deny pattern: `~/.ssh/**`, any `.ssh` dir or `id_*` key, cloud/VCS credentials, keyrings, shell startup files, systemd/launchd user units, ssh-mcp's config, tokens, audit log and the hosts' identity files, plus `transfer.deny_local`. This keeps an agent from uploading the operator's keys or planting a startup file.
- Result: `uploaded /home/me/dist → prod:/opt/app/dist (12 files, 3 dirs, 4.1M, 1.2s)`; audited as action `cp`.

### 7.13 Port forwards — `forward`
`core.Engine.Forward` (`forward` tool, `/api/v1/forward`, `ssh-mcp forward`) runs long-lived TCP forwards in the server; package `forward`, with `sshpool.Dial` (direct-tcpip), `Listen` (tcpip-forward) and `Watch` (a live connection and its death channel). Forward channels do not take command slots (sshd's MaxSessions does not count them).

- **Kinds.** Local (`-L`): listen here, dial `remote` from the host. Reverse (`reverse`, `-R`): the host listens on `remote`, connections are dialed to `local` here. `remote: 5432` means `localhost:5432`; a local forward without `local` listens on `127.0.0.1:<remote port>`, or on a free port when that one is taken.
- **Lifecycle.** `open` waits for the first connection attempt: a forward that cannot listen or reach its host is not kept (error returned). After that a supervisor keeps it alive: local forwards watch the SSH connection, reverse ones re-register their listener; on loss the state becomes `reconnecting`, attempts back off 1s→30s, and the forward comes back on the same address (a reverse port 0 is pinned to the allocated port). A changed host key is permanent: `failed`, listener closed, kept in the list until closed. Forwards belong to the caller's namespace, not to a session; they end on `close` (`id` or `all`), host removal/replacement, or server stop.
- **Status.** `f1 pg prod L 127.0.0.1:15432 → localhost:5432 up 2h · reconnects 1 · conns 1 (14 total, 1 failed) · tx 3.1K rx 120.4K` plus the last connection error; `--json` gives the counters. `open` adds a connect hint (well-known ports get a client command, e.g. `psql -h 127.0.0.1 -p 15432 …`) and, for local forwards, a one-time probe of the target (`target ok` / `target unreachable: …`).
- **Presets.** `forwards.<name>` in the config (`host`, `remote`, `local`, `reverse`, `autostart`); `open` by `name` returns the running one if it is already open. Autostart presets are opened in the background at `serve` and keep retrying while the host is down.
- **Policy.** Refused in readonly (the session's mode, or the host's starting mode capped by `max_mode` and the caller's ceiling). Reverse forwards expose this machine to the host: MCP callers need `agents.remote_forwards`. Local listeners of MCP callers and token holders are loopback-only. Open, close and every state change are audited (`forward_open`, `forward_close`, `forward_state`).

## 8. MCP tools (v1)

| Tool | Purpose |
|---|---|
| `run` | single command or batch; exec/shell; background; shaping; expect; since_last |
| `output` | slices/grep/jq over stored outputs |
| `job` | `read` (incremental) / `wait` / `kill` / `list` for background jobs |
| `fs` | `read`, `ls`, `stat`, `find`; `write`, `patch` outside readonly |
| `overview` | compact host health snapshot |
| `session` | `open` (with `mode`, `shell`), `list`, `close`, `set` (cwd/env), `hosts` (known aliases) |
| `policy` | `check '<cmd>'` → allow/deny + reason; `show <category>` |
| `wait` | block until conditions hold (port, tcp, http, service, file, new log line, cmd, job, process), all or any, with a timeout; replaces sleep+check loops (§5.5) |
| `logs` | journald unit / file / docker / whole journal → templates with counts, `level`, `grep`, `since`, `since_last` cursor; raw text kept as `out:oN` (§7.11) |
| `host` | only when `agents.manage_hosts: true`: `add` / `rm` host aliases at runtime (§9.1) |
| `cp` | copy files/trees between this machine and a host, `upload` / `download`, atomic, policy-checked (§7.12) |
| `forward` | local / reverse port forwards that reconnect on their own: `open`, `list` (state, traffic), `close` (§7.13) |

Resources (MCP): `sshmcp://hosts`, `sshmcp://sessions`, `sshmcp://output/{id}` — for clients that can pull resources without a tool call.

## 9. Configuration

`~/.config/ssh-mcp/config.yaml`:

```yaml
defaults:
  mode: standard                       # the agent can switch to readonly on its own
  idle_ttl: 30m
  persist_sessions: false
  storage: {dir: /tmp, max_size: 1GiB, inline_max: 64KiB}   # session dirs: <dir>/ssh-mcp-<sid>/
  output: {max_lines: 60, max_bytes: 8KiB, max_total: 24KiB}
  max_parallel: 8

hosts:
  prod:
    address: 148.251.6.51
    user: root
    identity: ~/.ssh/getblock-main     # a path; the key itself never reaches the model
    passphrase: keyring                # for an encrypted identity: keyring | env:NAME | file:/path
    readonly: {sandbox: auto}          # auto (bwrap if it works, otherwise AST) | bwrap | none
  legacy:
    address: 198.51.100.7
    password: env:LEGACY_PW            # keyring | env:NAME | file:/path; plaintext is rejected
  staging:
    ssh_config: staging                # take everything from ~/.ssh/config
  critical:
    address: 10.0.0.5
    mode: readonly                     # starting mode for this host
    max_mode: readonly                 # the agent cannot go higher

policy:
  extra_allow:
    - {cmd: "clickhouse-client", require: ["--readonly=1"]}
  deny_paths: ["/etc/shadow", "**/.ssh/id_*"]

http:
  listen: 127.0.0.1:7422               # /mcp for agents, /api/v1 for the CLI
  tokens_file: ~/.config/ssh-mcp/tokens   # bearer tokens, each with a list of allowed hosts and a max mode
audit:
  file: ~/.local/state/ssh-mcp/audit.jsonl

agents:
  manage_hosts: false                  # true registers the MCP `host` tool
  max_mode: standard                   # ceiling for mode/max_mode of agent-added hosts
  remote_forwards: false               # true lets MCP clients open reverse forwards (§7.13)

transfer:                              # cp limits for MCP clients and token holders (§7.12)
  local_roots: [~, /tmp]               # the default
  deny_local: []                       # extra globs on top of the built-in list
  max_files: 10000

forwards:                              # presets (§7.13)
  pg: {host: prod, remote: 5432, local: 15432, autostart: true}
```

Host authentication: ssh-agent → `identity` → keys from ssh_config → `password` (password and keyboard-interactive). `password` and `passphrase` hold only secret *references* (`internal/secret`): `keyring` (OS keychain, service `ssh-mcp`, account `<alias>/<kind>`), `env:NAME` or `file:/path`. A plaintext value is rejected by `host add` and when the secret is resolved, so a config file written by ssh-mcp never contains secrets, and the model never sees them (the tools only ever return the reference). Host key: strict checking against `known_hosts`; an unknown key is refused with the hint `ssh-mcp trust prod` (TOFU only via an explicit operator command, or `host add --trust`).

### 9.1 Runtime host management

`core.Engine.Host` (`host` tool on MCP, `/api/v1/host`, `ssh-mcp host add|rm|list`) adds or removes aliases while the server runs; no restart is needed. Fields mirror the host config (`address` accepts `[user@]host[:port]`, IPv6 in brackets; explicit `user`/`port` win), plus `trust`, `replace`, `temporary`, `keep_secrets`.

- **add**: validate → store inline secrets (CLI/REST only: `password_value`/`passphrase_value` go to the server keyring and the host gets `password: keyring`) → `SetHost` → resolve the target (auth must be usable) → optional `Trust` (TOFU, fingerprint returned) → `SaveHost` into the config file in place (skipped for `temporary`). Any failure rolls back the in-memory host, the keyring entries and the file. Replacing closes the host's sessions and drops its facts/bwrap-probe caches.
- **rm**: closes all sessions on the host (every namespace), drops caches, removes it from memory and the file, and deletes its keyring secrets unless `keep_secrets`.
- Add/rm are serialized by one engine mutex; every call is audited (`host_add`/`host_rm`, never with secrets).
- **Callers.** Tokens restricted to `hosts` cannot add or remove hosts. `Caller.MaxMode` caps the `mode`/`max_mode` written. MCP callers (`Client == "mcp"`) additionally need `agents.manage_hosts`; inline secret values are rejected (`bad_request`); `mode` and `max_mode` are capped at `agents.max_mode` (default `standard`, so `full` is never granted unless the operator raises it), an empty `max_mode` becomes that ceiling; the host is stored with `origin: agent`, and agents may only replace or remove hosts with `origin: agent`. `origin=agent` also shows in the `hosts` listing.
- **Secrets in transit.** CLI secret values reach the server in the HTTP request body: loopback by default, TLS for a remote server (§10).

## 10. HTTP server and multi-client

- `/mcp` — MCP Streamable HTTP; `/api/v1/{run,output,job,fs,overview,session,policy,wait,logs,host,cp,forward}` — REST for the CLI with the same requests as the MCP tools.
- Listens on `127.0.0.1` by default; binding to an external interface requires TLS (`--tls-cert/--tls-key`) and bearer tokens.
- A token defines a namespace: its own sessions, allowed hosts, max mode. Other tokens' sessions are invisible.
- Sessions survive client reconnects; `session list` shows who opened them.
- `/healthz`, `/metrics` (Prometheus: open connections, channels, commands, policy denials, bytes before/after shaping — to measure real savings).

## 11. Audit and observability

A JSONL record per command: time, client/token, host, session, mode, command, policy decision, exit, duration, raw/shaped bytes. `ssh-mcp audit tail`, `ssh-mcp audit stats` (including "tokens saved" = raw − shaped).

## 12. Testing

- **Unit:** policy (a table of hundreds of allow/deny cases, including bypasses: `$(rm x)`, `x=$(…)`, `find -exec`, `sed 's/a/b/w f'`, `awk 'BEGIN{system(…)}'`, `xargs rm`, `sudo -s`, `env -i bash`), shaping (golden files of real `apt`, `docker pull`, `journalctl` output), shell protocol framing.
- **Integration:** an embedded SSH server on `gliderlabs/ssh` in tests + a `linuxserver/openssh-server` docker container for e2e (reconnect, MaxSessions, timeouts, kill).
- **Mock e2e** (`test/e2emock`, `make e2e-mock`): the built binary — `serve`, the CLI and an MCP client — against the in-process emulator (`internal/sshtest`, which also serves SFTP, direct-tcpip and tcpip-forward); covers `cp` and `forward` including connection drops and outages (`DropConnections`, `RefuseConnections`). Runs with `go test ./...`, skipped with `-short`.
- **Docker e2e** (`test/e2e`) also covers `cp` round trips and policy, and local/reverse forwards surviving killed sshd connections.
- **Fuzz:** `go test -fuzz` for the policy parser and the marker parser.
- **Token benchmark:** a set of scenarios ("check health", "why won't service X start", "find what ate the disk") — comparing tokens for raw ssh vs ssh-mcp.

## 13. Roadmap

| Stage | Scope | Estimate |
|---|---|---|
| M0 | `ssh-mcp` repo, skeleton, config, sshpool (keepalive, reconnect, known_hosts, ProxyJump), audit | 2–3 days |
| M1 | sessions (exec + cwd/env tracking), single `run`, HTTP server with `/mcp` and `/api/v1`, CLI client (`run`, `sessions`) with server autostart | 3–4 days |
| M2 | batch (parallel/fail_fast/continue, preflight), local per-session output storage, `output`, jobs, basic shaping | 3–4 days |
| M3 | policy: AST, allowlist v1, standard/readonly at the agent's choice, sudo rules, bwrap auto-detect + wrapper, `policy check`, elicitation | 5–6 days |
| M4 | tokens: overview, compactors, since_last, expect/quiet, jq, budget, fs/SFTP, remote `$RT` for jobs | 4 days |
| M5 | TLS + bearer tokens/namespaces, metrics, `persist_sessions` | 2 days |
| M6 | shell mode, saga rollback | 3–4 days |

An MVP that is already pleasant to use: **M0–M3** (+ `overview` from M4).

## 14. Decisions made

| # | Question | Decision |
|---|---|---|
| 1 | Interfaces | MCP via an HTTP server (`/mcp`) + a separate CLI utility that talks to the same server (`/api/v1`). No stdio (§3.1) |
| 2 | Multi-host | No. One `run` = one host; fan-out is out of scope |
| 3 | Default mode | `standard`; the agent chooses `readonly` per session or per call; the operator can set `max_mode` per host (§6.1) |
| 4 | sudo in readonly | `sudo -n` is allowed for commands that pass the allowlist themselves; shells via sudo are forbidden (§6.1) |
| 5 | curl/wget | Allowed, including in readonly; only flags that write/read files on the host are forbidden (§6.3) |
| 6 | Output storage | Locally on the ssh-mcp side in `/tmp/ssh-mcp-<sid>/` (base dir via `storage.dir`, mirrors the remote layout), deleted on close/idle TTL + global limit (1 GiB, oldest evicted first), stale dirs cleaned on startup; audit log stays in `~/.local/state/ssh-mcp/`; on the host, a temp directory only in `standard` and only for jobs/atomic writes (§7.5) |
| 7 | Repository | Separate `ssh-mcp` repo |
| 8 | Readonly sandbox | bwrap automatically if it works on the host; AST+allowlist always; without bwrap — strict AST (§6.4) |

### Remaining open questions

1. CLI authentication to a local server on `127.0.0.1`: no token (current behaviour), or always a token from a `0600` file?

The repository is hosted on GitHub (`github.com/NikitosnikN/ssh-mcp`).
