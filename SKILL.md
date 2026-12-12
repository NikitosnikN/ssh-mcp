---
name: ssh-mcp
description: Work on remote Linux servers through ssh-mcp, which keeps SSH sessions open and offers batch commands, readonly mode, background jobs, log clustering, wait conditions and file editing with compact, token-efficient output. Use it instead of one-off `ssh host cmd` calls when inspecting, debugging or changing a server, through the MCP tools (run, output, job, fs, overview, session, policy, wait, logs) or the `ssh-mcp` CLI.
---

# ssh-mcp

ssh-mcp is a local server that keeps SSH connections and sessions open. Each
session tracks its working directory and environment between calls. You can
reach the same features through two interfaces:

- **MCP**: tools at `http://127.0.0.1:7422/mcp`.
- **CLI**: `ssh-mcp <command>`. It is a thin client that starts a local server
  if none is running.

Hosts are aliases from the operator's config (`ssh-mcp hosts` or `session
{action: hosts}`). Use these aliases, not raw addresses. If a host key is
unknown, ask the operator to run `ssh-mcp trust <host>`. Only when the
operator enabled `agents.manage_hosts` is there a `host` tool to add or remove
aliases (see below); otherwise ask the operator to add the host.

## Rules of thumb

1. **Start with `overview <host>`.** It returns OS, resources, disks, ports,
   failed units, top processes and recent errors in about 10 lines.
2. **Batch commands.** Send related commands in a single `run` call. Use
   `parallel` for independent checks. Each command runs in its own channel.
   `cd` carries over between sequential commands, but `export` does not; use
   `env` instead.
3. **Use readonly for investigation.** Set `readonly: true` per call (`--ro`)
   or open a readonly session. Switch to standard only when you need to make a
   change.
4. **Don't re-run commands to see more output.** Long output is truncated to
   its head and tail with a `[out:oN]` marker. Use `output` with `grep` and
   `context`, `lines`, or `jq` on that id.
5. **Use the specialised tools.** `logs` is better than `journalctl`/`tail`,
   `wait` is better than sleep loops, and `fs` is better than `cat`/`sed -i`/
   heredocs.
6. **Check results without reading output.** Use `expect` with `quiet`, which
   prints `N/N ok`, or `since_last`, which returns only a diff.

## Result format

```
prod s3k7qa2 cwd=/var/log [guard: readonly ast+bwrap] [~tok 106]
[1 systemctl is-active nginx] ok
active
[2 ss -tlnp] ok
local process
0.0.0.0:80 nginx×5
[3 false] exit=1
```

Header fields: host, session, cwd, the readonly guard (if any),
`[reconnected]` (if the connection was re-established), and the approximate
token count. Each command reports one of these statuses: `ok`, `exit=N`,
`timeout`, `skipped`, `cancelled`, `denied`, `error`, `job jN`. Empty stderr
is omitted.

Shaping is applied to output by default: ANSI codes are stripped, repeated
lines are collapsed (`×N`), tables are compacted (ss, docker ps, ps, df,
systemctl), and secrets are redacted. Use `raw: true` to turn this off.

## Modes and policy

| mode | who sets it | behaviour |
|---|---|---|
| `standard` (default) | agent | Anything runs, except **dangerous** commands (rm -r on shallow paths, mkfs, dd to devices, reboot, stopping sshd, firewall flush, force push, prune, …), which need confirmation. Sensitive paths (`/etc/shadow`, private keys, …) are denied. |
| `readonly` | agent (`--ro` / `readonly: true` / session mode) | Only allowlisted read commands. The shell AST is checked: no write redirects, `eval`, `source`, or `&`. If bwrap is available on the host, the filesystem is mounted read-only and `$TMPDIR` (`/dev/shm`) is a throwaway tmpfs. |
| `full` | operator config only | No checks. |

- If any command in a batch is denied, **the whole batch is rejected** and
  nothing runs. The response states the reason and suggests a fix.
- `policy check '<cmd>' --mode readonly` tells you whether a command will pass
  before you run it. `policy show [category]` lists the rules.
- `sudo X` is rewritten to `sudo -n X`, so it never prompts for a password.
- **Confirmation:** a dangerous command returns a confirmation request with a
  `confirm_token` that is valid for 5 minutes and can be used once. MCP
  clients with elicitation see a prompt. Otherwise, repeat the same call with
  `confirm_token`, or pass `--yes` on the CLI. Get the user's approval before
  you confirm anything destructive.

## MCP tools

| tool | key params |
|---|---|
| `run` | `host` or `session`; `cmds` (strings or `{cmd,id,expect,jq,timeout}`), `parallel`, `on_error` (`continue`\|`fail_fast`), `timeout`, `total_timeout`, `cwd`, `env`, `readonly`, `quiet`, `expect{exit,contains,not_contains,jq}`, `since_last`, `background`, `max_lines`, `budget_tokens`, `raw`, `confirm_token` |
| `output` | `id` (oN), `grep`, `context`, `lines` (`200-260`, `-50`), `jq`, `stream` (`stdout`\|`stderr`\|`both`) |
| `job` | `action` read\|wait\|kill\|list, `id` (jN), `timeout` (for wait), `session` |
| `fs` | `action` read\|ls\|stat\|write\|patch, `host`/`session`, `path`, `paths` (stat), `lines` (read), `content`+`mode` (write, atomic), `old`+`new` (patch, exact unique match) |
| `overview` | `host` or `session` (cached for 60s) |
| `session` | `action` open\|list\|close\|set\|hosts, `host`, `session`, `mode` (standard\|readonly), `cwd`, `env` (an empty value unsets the variable) |
| `policy` | `action` check\|show, `cmd`, `mode`, `sandbox`, `category` |
| `wait` | `host`/`session`, `for`: list of `{port}`, `{tcp:"h:p"}`, `{http, status?, contains?}`, `{service, state?}`, `{file}`, `{log, pattern}`, `{unit, pattern}`, `{cmd, contains?}`, `{job}`, `{process}`, each optionally with `absent`; `any`, `timeout` (60s default, 15m max), `interval` |
| `logs` | one of `unit`, `file`, `docker`, `journal`; `since` (`10m`, `2h`, `boot`), `level` (debug…crit), `grep` (ERE), `lines` (2000 default), `since_last` (new lines only), `raw`, `max_templates`, `sort` (severity\|count\|time), `budget_tokens` |
| `cp` | `action` upload\|download, `host`/`session`, `local` (absolute path on the ssh-mcp machine), `remote` (relative to the session cwd; an existing dir or a trailing `/` receives the source under its name), `recursive` |
| `forward` | `action` open\|list\|close; open: `host`/`session`, `remote` (target on the host, `5432` = localhost:5432), `local` (listen address here, default 127.0.0.1 + the remote port or a free one), or `reverse: true` (host listens on `remote`, connects to `local` here; operator opt-in), or `name` (config preset); close: `id` or `all` |
| `host` | only if enabled: `action` add\|rm, `alias`, `address` (`[user@]host[:port]`), `user`, `port`, `identity` (key path on the server), `password`/`passphrase` (**references only**: `env:NAME`, `file:/path`, `keyring`; never the secret itself), `proxy_jump`, `ssh_config`, `known_hosts`, `mode`/`max_mode` (capped by the operator), `trust` (record host key), `replace`, `temporary`, `keep_secrets` (rm) |

Resources: `sshmcp://hosts`, `sshmcp://sessions`, `sshmcp://output/{id}`.

`host add` validates that authentication can work and rolls back on failure.
You can only replace or remove hosts you added yourself (`origin=agent` in the
hosts list). Verify a host key with the operator before using `trust`.

If you pass `host` without `session`, the call uses that host's default
session. Open an explicit session when you need a separate cwd, env or mode.

Example `run` call:

```json
{"host":"prod","parallel":true,"readonly":true,
 "cmds":["systemctl is-active nginx","df -h /",
         {"cmd":"curl -s localhost:8080/health","expect":{"contains":"ok"}}]}
```

## CLI

Global flags: `--url` (`$SSH_MCP_URL`), `--token` (`$SSH_MCP_TOKEN`),
`-s/--session` (`$SSH_MCP_SESSION`), `--json`, `--no-autostart`. Flags can go
before or after positional arguments. Quote each command as a single argument.
Exit codes: `0` ok, `1` a command failed or was denied, `2` usage or transport
error.

```sh
ssh-mcp hosts                                  # = ssh-mcp host list
ssh-mcp host add prod root@1.2.3.4:22 --identity ~/.ssh/id_ed25519 --trust
ssh-mcp host add vm vm.local --password       # hidden prompt; stored in the server keyring
ssh-mcp host add db 10.0.0.9 --password-ref env:DB_PW --mode readonly [--temporary] [--replace]
ssh-mcp host rm vm [--keep-secrets]
ssh-mcp overview prod

ssh-mcp run prod 'cd /srv/app' 'git status -s' 'ls'        # sequential, cwd persists
ssh-mcp run prod -p 'systemctl is-active nginx' 'df -h /'  # parallel
ssh-mcp run prod --ro --fail-fast -t 30s 'cmd1' 'cmd2'
ssh-mcp run prod --quiet 'test -f /etc/app.yml' 'nginx -t'  # → "2/2 ok"
ssh-mcp run prod --since-last 'docker ps'                   # diff vs previous run
ssh-mcp run prod 'rm -rf /srv/old' --yes                    # confirm a dangerous cmd

ssh-mcp session open prod --ro              # → opened s3k7qa2 prod readonly
export SSH_MCP_SESSION=s3k7qa2              # later calls reuse it
ssh-mcp session set s3k7qa2 --standard --cwd /srv/app --env K=V
ssh-mcp sessions
ssh-mcp session close s3k7qa2

ssh-mcp out o12 --grep 'error|fail' -C 2
ssh-mcp out o12 --lines 100-160
ssh-mcp out o7 --jq '.items[].name'

ssh-mcp run prod --bg 'apt-get update'      # → job j1
ssh-mcp jobs
ssh-mcp job j1 read                         # incremental: only new output
ssh-mcp job j1 wait -t 5m
ssh-mcp job j1 kill

ssh-mcp logs prod --unit nginx --since 1h --level warn
ssh-mcp logs prod --file /var/log/app.log --new          # only lines since last call
ssh-mcp logs prod --docker api --grep 'timeout' --raw

ssh-mcp wait prod --port 8080 --http http://127.0.0.1:8080/health --status 200 -t 2m
ssh-mcp wait prod --service nginx --file /run/app.pid --any
ssh-mcp wait prod --log /var/log/app.log --pattern 'started' --job j1

ssh-mcp fs prod read /etc/nginx/nginx.conf --lines 1-40
ssh-mcp fs prod ls /etc/nginx
ssh-mcp fs prod stat /etc/hosts /etc/fstab
ssh-mcp fs prod patch /etc/nginx/nginx.conf --old 'worker_processes 1;' --new 'worker_processes auto;'
printf 'KEY=1\n' | ssh-mcp fs prod write /srv/app/.env --mode 0600

ssh-mcp cp ./app.tar.gz prod:/tmp/          # upload; dst dir or trailing / = into it
ssh-mcp cp -r prod:/etc/nginx ./nginx-bak    # download a tree
ssh-mcp cp -s s3k7qa2 ./x.conf :conf/        # ":" = the session's host, path relative to its cwd

ssh-mcp forward prod 5432                    # → f1 … up + "connect: 127.0.0.1:5432  e.g. psql …"
ssh-mcp forward prod 15432:db.internal:5432  # local 15432 → db.internal:5432 seen from prod
ssh-mcp forward prod -R 9000:3000            # prod localhost:9000 → 127.0.0.1:3000 here
ssh-mcp forward list                         # state, reconnects, conns, tx/rx
ssh-mcp forward close f1                     # or: close all

ssh-mcp policy check 'find / -name "*.log" -delete' --mode readonly
ssh-mcp policy show network
```

`wait` modifiers (`--status`, `--contains`, `--state`, `--pattern`, `--absent`)
apply to the closest condition flag before them.

## Recipes

- **Health check:** `overview` → `run` (parallel, readonly) with
  `systemctl --failed`, `df -h`, `free -m`, `ss -tlnp` → `logs --journal
  --level err --since 1h`.
- **Change config safely:** `fs read` → `fs patch` → `run 'nginx -t'` with
  `expect {exit:0}` → `run 'systemctl reload nginx'` → `wait --http …` → `logs
  --unit nginx --new`.
- **Long task:** `run --bg` → `wait --job jN -t 10m` (or `job jN read`
  periodically) → read the outcome.
- **Deploy check:** `run 'systemctl restart app'` → `wait --service app --port
  8080 --http …/health` → `logs --unit app --new --level warn`.
- **Ship a build:** `cp` upload (`recursive` for a dir) → `run` to install
  → `wait --service …`. Use `cp` download to fetch dumps or logs for local
  analysis instead of `cat`-ing large files.
- **Reach a private service:** `forward open` with `remote` = the service port
  → use the printed `connect:` address locally → `forward close` when done.
  Check `forward list` if it stops working: `reconnecting` shows the error.
- **Big output:** let it truncate, then `output oN --grep …`. Use `jq` for JSON
  output such as `docker inspect`, `ip -j addr` or `kubectl -o json`.

## Gotchas

- Commands run non-interactively without a TTY. Avoid pagers and prompts: use
  `--no-pager`, `-y`, `systemctl status --no-pager`, `top -b -n 1`.
- Commands that never finish (`tail -f`, `journalctl -f`, `watch`) hit the
  timeout. Use `logs --new`, `wait`, or `--bg` jobs instead.
- On timeout, the whole remote process group is killed.
- After a dropped connection, the next call reconnects and shows
  `[reconnected]`. The session's cwd and env are kept, but a command that was
  running when the connection dropped may or may not have completed.
- Sessions expire after 30 minutes idle (by default). Closing a session
  deletes its stored outputs and remote temp files.
- `cp` local paths are on the machine running ssh-mcp, must be absolute,
  and (for agents) lie under `transfer.local_roots`; SSH keys, shell rc files
  and ssh-mcp's own config are always refused. Uploads need standard mode.
- Forwards outlive sessions and keep running until closed; they are not
  allowed in readonly mode. A forward that cannot connect at all is not
  kept; one that was up retries forever (backoff up to 30s) and keeps its
  local port.
- In readonly mode with bwrap, `/tmp` is read-only too; write scratch files to
  `$TMPDIR` (a private `/dev/shm`), which disappears when the command ends.
