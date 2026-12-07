package engine

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/logpat"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
)

// Source kinds of a logs request.
const (
	srcJournal = "journal"
	srcUnit    = "unit"
	srcFile    = "file"
	srcDocker  = "docker"
)

// logPlan is a validated logs request.
type logPlan struct {
	kind   string
	target string // unit, file path or container; "" for the whole journal
	since  string // normalized --since value ("" = none)
	lines  int
	level  logpat.Level // LevelUnknown = no filter
	grep   string
	req    core.LogsRequest
}

// key identifies the source for the since_last cursor.
func (p *logPlan) key() string {
	return p.kind + "\x00" + p.target + "\x00" + p.grep + "\x00" + p.level.String()
}

// label is the human name of the source: "unit nginx", "file /var/log/x".
func (p *logPlan) label() string {
	if p.kind == srcJournal {
		return "journal"
	}
	return p.kind + " " + p.target
}

var (
	reSinceRel = regexp.MustCompile(`^-?(\d+)\s*(s|sec|m|min|h|hr|d|day|days|w)$`)
	reSinceAbs = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$`)
)

// planLogs validates req and fills defaults.
func planLogs(req core.LogsRequest) (*logPlan, error) {
	p := &logPlan{req: req, grep: req.Grep, lines: req.Lines}
	n := 0
	for _, s := range []struct {
		set    bool
		kind   string
		target string
	}{
		{req.Unit != "", srcUnit, req.Unit}, {req.File != "", srcFile, req.File},
		{req.Docker != "", srcDocker, req.Docker}, {req.Journal, srcJournal, ""},
	} {
		if s.set {
			n++
			p.kind, p.target = s.kind, s.target
		}
	}
	if n != 1 {
		return nil, core.Errf(core.ErrBadRequest, "set exactly one source: unit, file, docker or journal (got %d)", n)
	}
	if strings.ContainsAny(p.target, "\x00\n\r") {
		return nil, core.Errf(core.ErrBadRequest, "invalid %s name", p.kind)
	}
	if p.kind == srcUnit && strings.HasPrefix(p.target, "-") || p.kind == srcDocker && strings.HasPrefix(p.target, "-") {
		return nil, core.Errf(core.ErrBadRequest, "invalid %s name %q", p.kind, p.target)
	}
	switch {
	case p.lines < 0:
		return nil, core.Errf(core.ErrBadRequest, "lines must be positive")
	case p.lines == 0:
		p.lines = core.LogsDefaultLines
	case p.lines > core.LogsMaxLines:
		return nil, core.Errf(core.ErrBadRequest, "lines %d exceeds the maximum of %d", p.lines, core.LogsMaxLines)
	}
	if req.Level != "" {
		l, ok := logpat.ParseLevel(req.Level)
		if !ok {
			return nil, core.Errf(core.ErrBadRequest, "invalid level %q (debug | info | warn | error | crit)", req.Level)
		}
		p.level = l
	}
	if req.Grep != "" {
		if _, err := regexp.Compile(req.Grep); err != nil {
			return nil, core.Errf(core.ErrBadRequest, "invalid grep %q: %v", req.Grep, err)
		}
		if strings.ContainsAny(req.Grep, "\x00") {
			return nil, core.Errf(core.ErrBadRequest, "invalid grep")
		}
	}
	var err error
	if p.since, err = normSince(req.Since, p.kind); err != nil {
		return nil, err
	}
	switch req.Sort {
	case "", logpat.SortSeverity, logpat.SortCount, logpat.SortTime:
	default:
		return nil, core.Errf(core.ErrBadRequest, "invalid sort %q (severity | count | time)", req.Sort)
	}
	if req.MaxTemplates < 0 || req.BudgetTokens < 0 {
		return nil, core.Errf(core.ErrBadRequest, "max_templates and budget_tokens must not be negative")
	}
	if p.kind == srcFile && p.since != "" {
		return nil, core.Errf(core.ErrBadRequest, "since is not supported for files (use lines, grep or since_last)")
	}
	return p, nil
}

// normSince converts since into the argument of --since: journalctl takes
// "-10min", "2026-12-06 14:00:00" or boot (-b); docker takes "10m" or RFC 3339.
func normSince(s, kind string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if strings.EqualFold(s, "boot") {
		if kind != srcJournal && kind != srcUnit {
			return "", core.Errf(core.ErrBadRequest, "since=boot only works for journal and unit sources")
		}
		return "boot", nil
	}
	if m := reSinceRel.FindStringSubmatch(strings.ToLower(s)); m != nil {
		n, _ := strconv.Atoi(m[1])
		unit := map[string]string{"s": "s", "sec": "s", "m": "m", "min": "m", "h": "h", "hr": "h", "d": "d", "day": "d", "days": "d", "w": "w"}[m[2]]
		if unit == "w" {
			n, unit = n*7, "d"
		}
		if unit == "d" {
			n, unit = n*24, "h"
		}
		return strconv.Itoa(n) + unit, nil
	}
	if reSinceAbs.MatchString(s) {
		return s, nil
	}
	return "", core.Errf(core.ErrBadRequest, "invalid since %q (10m, 2h, 1d, RFC 3339 or boot)", s)
}

// journalSince renders p.since for journalctl --since.
func journalSince(since string) string {
	if d, ok := relDuration(since); ok {
		return "-" + strconv.Itoa(int(d.Seconds())) + "s"
	}
	return strings.Replace(strings.TrimSuffix(since, "Z"), "T", " ", 1)
}

// relDuration parses "90s", "10m", "2h".
func relDuration(s string) (time.Duration, bool) {
	if s == "" || s == "boot" {
		return 0, false
	}
	d, err := time.ParseDuration(s)
	return d, err == nil
}

// logCursor is the since_last position of one source.
type logCursor struct {
	journal string // journalctl cursor
	inode   string // file identity "dev:inode"
	offset  int64  // file size already consumed
	stamp   string // docker: last timestamp seen
}

func shq(s string) string { return session.Quote(s) }

// buildJournalCmd builds the journalctl command line. Entries come out as
// one JSON object per line, followed by a "-- cursor:" line.
//
// How -n combines with --since differs between systemd versions, so a time
// window is cut to the newest entries with tail instead. After a cursor, -n
// limits the entries after it, which is what since_last wants.
func buildJournalCmd(p *logPlan, cur *logCursor) string {
	args := []string{"journalctl", "--no-pager", "-o", "json", "--show-cursor"}
	if p.kind == srcUnit {
		args = append(args, "-u", shq(p.target))
	}
	if pr, ok := p.level.JournalPriority(); ok {
		args = append(args, "-p", pr)
	}
	tailCut := false
	switch {
	case cur != nil && cur.journal != "":
		args = append(args, "--after-cursor", shq(cur.journal), "-n", strconv.Itoa(p.lines))
	case p.since == "boot":
		args, tailCut = append(args, "-b"), true
	case p.since != "":
		args, tailCut = append(args, "--since", shq(journalSince(p.since))), true
	default:
		args = append(args, "-n", strconv.Itoa(p.lines))
	}
	cmd := strings.Join(args, " ")
	if p.grep != "" {
		// Done on the host rather than with --grep, which needs a newer
		// journalctl built with pcre2. The cursor line must survive.
		cmd += " | { grep -E -a -e " + shq(p.grep) + " -e '^-- cursor:' || true; }"
	}
	if tailCut {
		cmd += " | tail -n " + strconv.Itoa(p.lines+1) // +1: the cursor line
	}
	return cmd
}

// buildDockerCmd builds `docker logs`; stderr is merged into stdout.
func buildDockerCmd(p *logPlan, cur *logCursor) string {
	args := []string{"docker", "logs", "--timestamps", "--tail", strconv.Itoa(p.lines)}
	switch {
	case cur != nil && cur.stamp != "":
		args = append(args, "--since", shq(cur.stamp))
	case p.since != "" && p.since != "boot":
		args = append(args, "--since", shq(p.since))
	}
	args = append(args, "--", shq(p.target), "2>&1")
	cmd := strings.Join(args, " ")
	if p.grep != "" {
		cmd += " | { grep -E -a -e " + shq(p.grep) + " || true; }"
	}
	return cmd
}

// fileStatPrefix starts the first output line of a file read:
// "\x1eSTAT <dev:inode> <size>".
const fileStatPrefix = "\x1eSTAT "

// buildFileCmd reads a file. The first output line carries identity and the
// size up to the last complete line, so the engine can place the cursor and
// detect rotation. With a cursor on the same inode and a size that did not
// shrink, only the appended bytes are read.
func buildFileCmd(p *logPlan, cur *logCursor) string {
	n := strconv.Itoa(p.lines)
	var sb strings.Builder
	sb.WriteString("f=" + shq(p.target) + "\n")
	sb.WriteString(`[ -f "$f" ] || { echo "$f: not a regular file" >&2; exit 66; }` + "\n")
	sb.WriteString(`[ -r "$f" ] || { echo "$f: permission denied" >&2; exit 66; }` + "\n")
	sb.WriteString(`id=$(stat -c '%d:%i' -- "$f" 2>/dev/null || stat -f '%d:%i' -- "$f")` + "\n")
	sb.WriteString(`sz=$(wc -c < "$f" | tr -d ' ')` + "\n")
	// A partial last line (still being written) is left for the next call.
	sb.WriteString(`part=0` + "\n")
	sb.WriteString(`if [ "$sz" -gt 0 ] && [ "$(tail -c 1 -- "$f" | wc -l | tr -d ' ')" -eq 0 ]; then` + "\n")
	sb.WriteString(`  part=$(tail -n 1 -- "$f" | wc -c | tr -d ' '); sz=$((sz - part))` + "\n")
	sb.WriteString("fi\n")
	sb.WriteString(`printf '\036STAT %s %s\n' "$id" "$sz"` + "\n")
	initial := `if [ "$part" -gt 0 ]; then tail -n ` + strconv.Itoa(p.lines+1) + ` -- "$f" | sed '$d'; else tail -n ` + n + ` -- "$f"; fi`
	if cur != nil && cur.inode != "" {
		old := strconv.FormatInt(cur.offset, 10)
		sb.WriteString(`if [ "$id" = ` + shq(cur.inode) + ` ] && [ "$sz" -ge ` + old + ` ]; then` + "\n")
		// head -c 0 is an error on BSD, so "nothing new" is handled apart.
		sb.WriteString(`  if [ "$sz" -eq ` + old + ` ]; then src() { :; }; else` + "\n")
		sb.WriteString(`    src() { tail -c +` + strconv.FormatInt(cur.offset+1, 10) + ` -- "$f" | head -c $((sz - ` + old + `)); }` + "\n  fi\n")
		sb.WriteString("else\n  src() { " + initial + "; }\nfi\n")
	} else {
		sb.WriteString("src() { " + initial + "; }\n")
	}
	if p.grep != "" {
		sb.WriteString("src | { grep -E -a -e " + shq(p.grep) + " || true; }\n")
	} else {
		sb.WriteString("src\n")
	}
	return sb.String()
}

// checkCmd is the simple command the guard is asked about. It stands for the
// read the script performs; the script itself is plumbing around it.
func checkCmd(p *logPlan) string {
	var cmd string
	switch p.kind {
	case srcFile:
		cmd = "tail -n " + strconv.Itoa(p.lines) + " -- " + shq(p.target)
	case srcDocker:
		cmd = "docker logs --timestamps --tail " + strconv.Itoa(p.lines) + " -- " + shq(p.target)
	default:
		cmd = "journalctl --no-pager -o json -n " + strconv.Itoa(p.lines)
		if p.kind == srcUnit {
			cmd += " -u " + shq(p.target)
		}
	}
	if p.grep != "" {
		cmd += " | grep -E -- " + shq(p.grep)
	}
	return cmd
}
