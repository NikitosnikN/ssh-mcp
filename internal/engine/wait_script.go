package engine

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
)

// The wait script is a POSIX sh program fed to `sh -s` on stdin, so no
// condition value appears in a process command line (a `process` condition
// would otherwise match the script itself). The program body is a single
// brace group: sh parses it completely before running anything, so no child
// can swallow the rest of the script from stdin.
//
// User values only ever appear in quoted assignments (A<k>, B<k>, S<k>);
// the check functions are constant text. The script loops on the host until
// the conditions hold or the deadline passes and prints one line per remote
// condition on stdout:
//
//	R<TAB><n><TAB><1 met | 0 not met><TAB><last observed value>
//
// n is the 1-based position of the condition in WaitRequest.For. An X line
// reports a problem with the request itself (an invalid pattern).

const waitHead = `{
NL='
'
now() { _d=$(date +%s 2>/dev/null); case $_d in ''|*[!0-9]*) return 1;; esac; echo "$_d"; }
rem() { _n=$(now) && [ -n "$DL" ] || { echo "$SECS"; return; }; _t=$((DL-_n)); [ "$_t" -lt 1 ] && _t=1; echo "$_t"; }
tmo() { _s=$1; shift; if command -v timeout >/dev/null 2>&1; then timeout "$_s" "$@"; else "$@"; fi; }
tcpr() {
  if command -v bash >/dev/null 2>&1; then
    if command -v timeout >/dev/null 2>&1; then
      timeout 3 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2" >/dev/null 2>&1 </dev/null
    else
      bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2" >/dev/null 2>&1 </dev/null
    fi
  elif command -v nc >/dev/null 2>&1; then
    nc -z -w 3 "$1" "$2" >/dev/null 2>&1 </dev/null
  else
    return 2
  fi
}
tcpc() { tcpr "$@"; _x=$?; [ $_x -eq 0 ] && return 0; [ $_x -eq 2 ] && return 2; return 1; }
okc() { case "$1" in 2??|3??) return 0;; esac; return 1; }
rep() { _m=0; [ "$2" -eq 0 ] && _m=1; printf 'R\t%s\t%s\t%s\n' "$1" "$_m" "$(printf '%s' "$3" | tr '\n\r\t' '   ' | cut -c1-200)"; }
SHX=sh; command -v bash >/dev/null 2>&1 && SHX=bash
`

// invert flips met/not-met of a check that sets r (2 = cannot check stays).
const invert = "  if [ $r -eq 0 ]; then r=1; elif [ $r -eq 1 ]; then r=0; fi\n"

// checks holds the constant check function of every kind; @K@ is the
// 1-based condition number. Each function sets V@K@ to the observed value
// and returns 0 when the condition holds, 1 when not, 2 when it cannot be
// checked on this host.
var checks = map[string]string{
	core.WaitPort: `w@K@() {
  if command -v ss >/dev/null 2>&1; then ss -ltn 2>/dev/null | grep -Eq ":$A@K@[[:space:]]"; r=$?
  else tcpc 127.0.0.1 "$A@K@"; r=$?; fi
  case $r in 0) V@K@=listening;; 2) V@K@='cannot check';; *) V@K@=closed;; esac
@INV@  return $r
}
`,
	core.WaitTCP: `w@K@() {
  tcpc "$A@K@" "$B@K@"; r=$?
  case $r in 0) V@K@=open;; 2) V@K@='cannot check';; *) V@K@=refused;; esac
@INV@  return $r
}
`,
	core.WaitHTTP: `w@K@() {
  if ! command -v curl >/dev/null 2>&1; then V@K@='curl missing'; return 2; fi
  _c=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$A@K@" 2>/dev/null </dev/null)
  _c=${_c:-000}; V@K@=$_c
  @STATUS@
}
`,
	"http+body": `w@K@() {
  if ! command -v curl >/dev/null 2>&1; then V@K@='curl missing'; return 2; fi
  _o=$(curl -s -m 5 -w "${NL}%{http_code}" "$A@K@" 2>/dev/null </dev/null)
  _c=${_o##*"$NL"}; _c=${_c:-000}; V@K@=$_c
  @STATUS@ || return 1
  printf '%s' "${_o%"$NL"*}" | head -c 65536 | grep -qF -- "$B@K@" || { V@K@="$_c (no match)"; return 1; }
  return 0
}
`,
	core.WaitService: `w@K@() {
  if ! command -v systemctl >/dev/null 2>&1; then V@K@='systemctl missing'; return 2; fi
  _v=$(systemctl is-active "$A@K@" 2>/dev/null </dev/null)
  V@K@=${_v:-unknown}
  [ "$_v" = "$S@K@" ]
}
`,
	core.WaitFile: `w@K@() {
  if [ -e "$A@K@" ]; then V@K@=exists; r=0; else V@K@=missing; r=1; fi
@INV@  return $r
}
`,
	core.WaitLog: `w@K@() {
  [ "$H@K@" = 1 ] && return 0
  _z=$({ wc -c < "$A@K@"; } 2>/dev/null | tr -d ' \t'); _z=${_z:-0}
  [ "$_z" -lt "$O@K@" ] && O@K@=0
  _l=$({ tail -c +$((O@K@+1)) "$A@K@" | grep -E -- "$B@K@" | head -n 1; } 2>/dev/null </dev/null)
  if [ -n "$_l" ]; then H@K@=1; V@K@=$_l; return 0; fi
  if [ -e "$A@K@" ]; then V@K@='no match'; else V@K@='file missing'; fi
  return 1
}
`,
	core.WaitUnit: `w@K@() {
  [ "$H@K@" = 1 ] && return 0
  if ! command -v journalctl >/dev/null 2>&1; then V@K@='journalctl missing'; return 2; fi
  if [ -n "$C@K@" ]; then _a="--after-cursor=$C@K@"; else _a="--since=$D@K@"; fi
  _l=$(journalctl -u "$A@K@" "$_a" -o cat --no-pager -q 2>/dev/null </dev/null | grep -E -- "$B@K@" | head -n 1)
  if [ -n "$_l" ]; then H@K@=1; V@K@=$_l; return 0; fi
  V@K@='no match'
  return 1
}
`,
	core.WaitCmd: `w@K@() {
  _o=$(tmo "$(rem)" "$SHX" -c "$A@K@" 2>/dev/null </dev/null); _r=$?
  V@K@="exit $_r"
  [ $_r -eq 0 ] || return 1
@CONTAINS@  return 0
}
`,
	core.WaitProcess: `w@K@() {
  if ! command -v pgrep >/dev/null 2>&1; then V@K@='pgrep missing'; return 2; fi
  _n=$(pgrep -f -- "$A@K@" 2>/dev/null </dev/null | grep -vx "$$" | wc -l | tr -d ' \t')
  if [ "${_n:-0}" -gt 0 ]; then V@K@="$_n running"; r=0; else V@K@='not running'; r=1; fi
@INV@  return $r
}
`,
}

const cmdContains = `  printf '%s' "$_o" | grep -qF -- "$B@K@" || { V@K@='exit 0, no match'; return 1; }
`

// assign renders a quoted shell assignment.
func assign(name, k, val string) string { return name + k + "=" + session.Quote(val) + "\n" }

// pathAssign assigns a path, keeping a leading ~ expandable.
func pathAssign(name, k, p string) string {
	switch {
	case p == "~":
		return name + k + "=\"$HOME\"\n"
	case strings.HasPrefix(p, "~/"):
		return name + k + "=\"$HOME\"/" + session.Quote(p[2:]) + "\n"
	}
	return assign(name, k, p)
}

// patCheck aborts the script with an X line when pat is not a valid ERE.
func patCheck(k string) string {
	return `echo x | grep -E -- "$B` + k + `" >/dev/null 2>&1; [ $? -gt 1 ] && { printf 'X\t%s\n' 'invalid pattern in condition ` + k + `'; exit 3; }` + "\n"
}

// condParts returns the variable assignments and the check function of one
// condition (k is its 1-based number).
func condParts(k string, kind string, c core.WaitCond) (vars, fn string) {
	key := kind
	repl := map[string]string{"@INV@": ""}
	if c.Absent {
		repl["@INV@"] = invert
	}
	switch kind {
	case core.WaitPort:
		vars = assign("A", k, strconv.Itoa(c.Port))
	case core.WaitTCP:
		host, port, _ := net.SplitHostPort(c.TCP)
		vars = assign("A", k, host) + assign("B", k, port)
	case core.WaitHTTP:
		vars = assign("A", k, c.HTTP)
		repl["@STATUS@"] = `okc "$_c"`
		if c.Status != 0 {
			vars += assign("S", k, strconv.Itoa(c.Status))
			repl["@STATUS@"] = `[ "$_c" = "$S` + k + `" ]`
		}
		if c.Contains != "" {
			key = "http+body"
			vars += assign("B", k, c.Contains)
		}
	case core.WaitService:
		state := c.State
		if state == "" {
			state = "active"
		}
		vars = assign("A", k, c.Service) + assign("S", k, state)
	case core.WaitFile:
		vars = pathAssign("A", k, c.File)
	case core.WaitLog:
		vars = pathAssign("A", k, c.Log) + assign("B", k, c.Pattern) + "H" + k + "=0\n" + patCheck(k) +
			"O" + k + `=$({ wc -c < "$A` + k + `"; } 2>/dev/null | tr -d ' \t'); O` + k + "=${O" + k + ":-0}\n"
	case core.WaitUnit:
		vars = assign("A", k, c.Unit) + assign("B", k, c.Pattern) + "H" + k + "=0\n" + patCheck(k) +
			"C" + k + `=$(journalctl -u "$A` + k + `" -n 0 --show-cursor --no-pager 2>/dev/null </dev/null | sed -n 's/^-- cursor: //p' | tail -n 1)` + "\n" +
			"D" + k + "=$(date '+%Y-%m-%d %H:%M:%S')\n"
	case core.WaitCmd:
		vars = assign("A", k, c.Cmd)
		repl["@CONTAINS@"] = ""
		if c.Contains != "" {
			vars += assign("B", k, c.Contains)
			repl["@CONTAINS@"] = cmdContains
		}
	case core.WaitProcess:
		vars = assign("A", k, c.Process)
	}
	fn = checks[key]
	for from, to := range repl {
		fn = strings.ReplaceAll(fn, from, to)
	}
	return vars, strings.ReplaceAll(fn, "@K@", k)
}

// buildWaitScript renders the remote script for the non-job conditions of p.
func buildWaitScript(p *waitPlan) string {
	var sb strings.Builder
	sb.WriteString(waitHead)
	nr := 0
	for i := range p.conds {
		if p.remote(i) {
			nr++
		}
	}
	anyFlag := 0
	if p.any {
		anyFlag = 1
	}
	secs := int((p.timeout + time.Second - 1) / time.Second)
	// A failed date (e.g. fork failure under load) must not collapse the
	// deadline to "now": DL stays empty and is set on the next good reading.
	fmt.Fprintf(&sb, "ANY=%d; NR=%d; SECS=%d; DL=; T0=$(now) && DL=$((T0+SECS))\n", anyFlag, nr, secs)

	var funcs, calls, reps []string
	for i, c := range p.conds {
		if !p.remote(i) {
			continue
		}
		k := strconv.Itoa(i + 1)
		vars, fn := condParts(k, p.kind(i), c)
		sb.WriteString(vars)
		funcs = append(funcs, fn)
		calls = append(calls, fmt.Sprintf("  w%[1]s; R%[1]s=$?; [ $R%[1]s -eq 0 ] && M=$((M+1))\n", k))
		reps = append(reps, fmt.Sprintf("rep %[1]s \"$R%[1]s\" \"$V%[1]s\"\n", k))
	}
	for _, f := range funcs {
		sb.WriteString(f)
	}
	sb.WriteString("DONE=0\nwhile :; do\n  M=0\n")
	for _, c := range calls {
		sb.WriteString(c)
	}
	sb.WriteString(`  if [ "$ANY" = 1 ]; then [ $M -ge 1 ] && { DONE=1; break; }; else [ $M -eq $NR ] && { DONE=1; break; }; fi
  if _n=$(now); then [ -z "$DL" ] && DL=$((_n+SECS)); [ "$_n" -ge "$DL" ] && break; fi
  sleep ` + sleepArg(p.interval) + ` 2>/dev/null || sleep 1
done
`)
	for _, r := range reps {
		sb.WriteString(r)
	}
	sb.WriteString("[ $DONE -eq 1 ]\n}\nexit $?\n")
	return sb.String()
}

// sleepArg formats d for sleep(1): whole seconds, else a fraction.
func sleepArg(d time.Duration) string {
	if d%time.Second == 0 {
		return strconv.Itoa(int(d / time.Second))
	}
	return strconv.FormatFloat(d.Seconds(), 'f', 3, 64)
}

// waitObs is what the script observed for one condition.
type waitObs struct {
	met bool
	val string
}

// parseWaitOutput reads the R lines of the script. A non-empty problem is a
// request error reported by the script itself (X line).
func parseWaitOutput(out string) (obs map[int]waitObs, problem string) {
	obs = map[int]waitObs{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.SplitN(line, "\t", 4)
		switch {
		case len(f) >= 2 && f[0] == "X":
			problem = f[1]
		case len(f) == 4 && f[0] == "R":
			n, err := strconv.Atoi(f[1])
			if err != nil || n < 1 {
				continue
			}
			obs[n-1] = waitObs{met: f[2] == "1", val: strings.ToValidUTF8(f[3], "?")}
		}
	}
	return obs, problem
}
