package output

import (
	"fmt"
	"regexp"
	"strings"
)

// Compact rewrites the stdout of well-known commands into a denser form. cmd
// is the command string as typed; only its first simple command is looked at
// (sudo and env assignments are ignored). It returns false when the command
// is not recognized or the output does not have the expected shape, in which
// case the caller keeps the original output.
func Compact(cmd string, stdout []byte) ([]byte, bool) {
	words, ok := firstCommand(cmd)
	if !ok || len(words) == 0 {
		return nil, false
	}
	text := StripControl(string(stdout))
	var out string
	switch words[0] {
	case "ss":
		out, ok = compactSS(words[1:], text)
	case "docker":
		out, ok = compactDocker(words[1:], text)
	case "df":
		out, ok = compactDF(words[1:], text)
	case "systemctl":
		out, ok = compactSystemctl(words[1:], text)
	case "ps":
		out, ok = compactPS(words[1:], text)
	default:
		return nil, false
	}
	if !ok {
		return nil, false
	}
	return []byte(out), true
}

// firstCommand returns the words of the first simple command of cmd without
// leading sudo/env/VAR=x, or false for pipelines and compound commands,
// because their output is not the output of the first command.
func firstCommand(cmd string) ([]string, bool) {
	cmd = strings.TrimSpace(cmd)
	if strings.ContainsAny(cmd, "|;&<>`$(){}\n") {
		return nil, false
	}
	w := strings.Fields(cmd)
	for len(w) > 0 {
		switch {
		case w[0] == "sudo" || w[0] == "env" || w[0] == "command" || w[0] == "nice":
			w = w[1:]
			for len(w) > 0 && strings.HasPrefix(w[0], "-") && w[0] != "-" {
				w = w[1:]
			}
		case strings.Contains(w[0], "=") && !strings.HasPrefix(w[0], "-"):
			w = w[1:]
		default:
			if i := strings.LastIndexByte(w[0], '/'); i >= 0 {
				w[0] = w[0][i+1:]
			}
			return w, true
		}
	}
	return nil, false
}

// hasShortFlag reports whether args contain a short-option cluster with flag c.
func hasShortFlag(args []string, c byte) bool {
	for _, a := range args {
		if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a, c) > 0 {
			return true
		}
	}
	return false
}

func hasArg(args []string, names ...string) bool {
	for _, a := range args {
		for _, n := range names {
			if a == n || strings.HasPrefix(a, n+"=") {
				return true
			}
		}
	}
	return false
}

func nonEmptyLines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, " \t\r")
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// ---- ss -------------------------------------------------------------------

var (
	reUsers = regexp.MustCompile(`users:\(\((.*)\)\)`)
	reProc  = regexp.MustCompile(`"([^"]*)",pid=(\d+)`)
)

// compactSS handles `ss -tlnp` style listings and prints
// `proto local process` (header kept), folding repeated processes into name×N.
func compactSS(args []string, text string) (string, bool) {
	if !(hasShortFlag(args, 'l') || hasShortFlag(args, 'a') || hasArg(args, "--listening")) {
		return "", false
	}
	lines := nonEmptyLines(text)
	if len(lines) < 2 {
		return "", false
	}
	hdr := strings.Fields(lines[0])
	col := func(name string) int {
		for i, h := range hdr {
			if h == name {
				return i
			}
		}
		return -1
	}
	// Local Address:Port is the third column from Recv-Q on; with the Netid
	// column present fields are Netid State Recv-Q Send-Q Local Peer Process.
	local := col("Local")
	if local < 0 {
		return "", false
	}
	hasNetid := hdr[0] == "Netid"
	var sb strings.Builder
	if hasNetid {
		sb.WriteString("proto local process")
	} else {
		sb.WriteString("local process")
	}
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		minF := 5
		if hasNetid {
			minF = 6
		}
		if len(f) < minF {
			return "", false
		}
		proc := ""
		if m := reUsers.FindStringSubmatch(l); m != nil {
			proc = foldProcs(m[1])
		}
		sb.WriteByte('\n')
		idx := minF - 2 // Local Address:Port
		if hasNetid {
			sb.WriteString(f[0] + " ")
		}
		sb.WriteString(f[idx])
		if proc != "" {
			sb.WriteString(" " + proc)
		}
	}
	return sb.String(), true
}

// foldProcs turns `"nginx",pid=1,fd=6),("nginx",pid=2,fd=6` into `nginx×2`.
func foldProcs(inner string) string {
	var names []string
	count := map[string]int{}
	for _, m := range reProc.FindAllStringSubmatch(inner, -1) {
		if count[m[1]] == 0 {
			names = append(names, m[1])
		}
		count[m[1]]++
	}
	parts := make([]string, 0, len(names))
	for _, n := range names {
		if count[n] > 1 {
			parts = append(parts, fmt.Sprintf("%s×%d", n, count[n]))
		} else {
			parts = append(parts, n)
		}
	}
	return strings.Join(parts, ",")
}

// ---- docker ps ------------------------------------------------------------

// compactDocker handles `docker ps` with the default format and prints
// `name status image`.
func compactDocker(args []string, text string) (string, bool) {
	if len(args) == 0 || (args[0] != "ps" && !(args[0] == "container" && len(args) > 1 && args[1] == "ls")) {
		return "", false
	}
	if hasArg(args, "--format", "-q", "--quiet", "--no-trunc") || hasShortFlag(args, 'q') {
		return "", false
	}
	lines := nonEmptyLines(text)
	if len(lines) == 0 {
		return "", false
	}
	h := lines[0]
	if !strings.HasPrefix(h, "CONTAINER ID") {
		return "", false
	}
	pos := func(name string) int { return strings.Index(h, name) }
	cols := []string{"CONTAINER ID", "IMAGE", "COMMAND", "CREATED", "STATUS", "PORTS", "NAMES"}
	idx := make([]int, len(cols))
	prev := -1
	for i, c := range cols {
		idx[i] = pos(c)
		if idx[i] < 0 || idx[i] <= prev {
			return "", false
		}
		prev = idx[i]
	}
	field := func(l string, i int) string {
		start := idx[i]
		end := len(l)
		if i+1 < len(idx) {
			end = idx[i+1]
		}
		if start >= len(l) {
			return ""
		}
		return strings.TrimSpace(l[start:min(end, len(l))])
	}
	var sb strings.Builder
	sb.WriteString("name status image")
	for _, l := range lines[1:] {
		if len(l) < idx[len(idx)-1] {
			return "", false
		}
		// NAMES is the last column and may be absent from ragged lines.
		sb.WriteString("\n" + field(l, 6) + " " + field(l, 4) + " " + field(l, 1))
	}
	return sb.String(), true
}

// ---- df -------------------------------------------------------------------

var dfSkipFS = map[string]bool{
	"tmpfs": true, "devtmpfs": true, "overlay": true, "squashfs": true,
	"efivarfs": true, "devfs": true, "none": true,
}

// compactDF drops pseudo filesystems from `df` output.
func compactDF(args []string, text string) (string, bool) {
	if hasArg(args, "-t", "--type", "-a", "--all", "-i", "--inodes", "--output") || hasShortFlag(args, 'a') || hasShortFlag(args, 'i') {
		return "", false
	}
	lines := nonEmptyLines(text)
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "Filesystem") {
		return "", false
	}
	out := []string{lines[0]}
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) < 6 {
			return "", false // wrapped long filesystem names, give up
		}
		if dfSkipFS[f[0]] || strings.HasPrefix(f[len(f)-1], "/snap/") {
			continue
		}
		out = append(out, l)
	}
	if len(out) == len(lines) {
		return "", false
	}
	return strings.Join(out, "\n"), true
}

// ---- systemctl status -----------------------------------------------------

var reUnitPrefix = regexp.MustCompile(`^\s*(Active|Main PID|Memory|CPU|Loaded):`)

// compactSystemctl handles `systemctl status UNIT`: it keeps the unit title,
// Active, Main PID, Memory, CPU and the last 5 journal lines.
func compactSystemctl(args []string, text string) (string, bool) {
	if len(args) == 0 || args[0] != "status" {
		return "", false
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) < 2 {
		return "", false
	}
	title := strings.TrimSpace(lines[0])
	title = strings.TrimLeft(title, "●○×* \t")
	var keep []string
	hasActive := false
	logStart := -1
	for i, l := range lines[1:] {
		m := reUnitPrefix.FindStringSubmatch(l)
		if m != nil {
			if m[1] == "Loaded" {
				continue
			}
			if m[1] == "Active" {
				hasActive = true
			}
			keep = append(keep, strings.TrimSpace(l))
			continue
		}
		if logStart < 0 && isJournalLine(l) {
			logStart = i + 1
		}
	}
	if !hasActive {
		return "", false
	}
	var logs []string
	if logStart >= 0 {
		for _, l := range lines[logStart:] {
			if t := strings.TrimSpace(l); t != "" && isJournalLine(l) {
				logs = append(logs, t)
			}
		}
		if len(logs) > 5 {
			logs = logs[len(logs)-5:]
		}
	}
	out := append([]string{title}, keep...)
	out = append(out, logs...)
	return strings.Join(out, "\n"), true
}

var reJournal = regexp.MustCompile(`^\s*([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)`)

func isJournalLine(l string) bool { return reJournal.MatchString(l) }

// ---- ps aux ---------------------------------------------------------------

const psCmdMax = 60

// compactPS handles `ps aux` / `ps -ef` style output: header and rows are
// kept, the COMMAND column is truncated to 60 characters.
func compactPS(args []string, text string) (string, bool) {
	lines := nonEmptyLines(text)
	if len(lines) < 2 {
		return "", false
	}
	hdr := strings.Fields(lines[0])
	if len(hdr) < 2 || hdr[len(hdr)-1] != "COMMAND" && hdr[len(hdr)-1] != "CMD" {
		return "", false
	}
	ncol := len(hdr)
	out := []string{strings.Join(hdr, " ")}
	for _, l := range lines[1:] {
		// Split into ncol-1 fields and the rest (the command with spaces).
		rest := strings.TrimLeft(l, " ")
		fields := make([]string, 0, ncol)
		for len(fields) < ncol-1 {
			i := strings.IndexAny(rest, " \t")
			if i < 0 {
				return "", false
			}
			fields = append(fields, rest[:i])
			rest = strings.TrimLeft(rest[i:], " \t")
		}
		fields = append(fields, truncateRunes(rest, psCmdMax))
		out = append(out, strings.Join(fields, " "))
	}
	return strings.Join(out, "\n"), true
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
