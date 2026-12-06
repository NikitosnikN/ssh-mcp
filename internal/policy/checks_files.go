package policy

import (
	"regexp"
	"strings"
)

func checkFind(args []string, sandbox bool) error {
	for _, a := range args {
		// find parses its own multi-character flags; match them exactly.
		switch a {
		case "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls":
			return vio("deny-flag:"+a, "find "+a+" executes commands or writes files", "pipe find into xargs with a read-only command")
		}
	}
	return nil
}

func checkUniq(args []string, sandbox bool) error {
	if sandbox {
		return nil
	}
	// uniq [OPTION]... [INPUT [OUTPUT]]: a second operand is an output file.
	n := 0
	skip := false
	for _, a := range args {
		if skip {
			skip = false
			continue
		}
		switch {
		case a == "-f" || a == "-s" || a == "-w" || a == "--skip-fields" || a == "--skip-chars" || a == "--check-chars":
			skip = true
		case strings.HasPrefix(a, "-") && a != "-":
		default:
			n++
		}
	}
	if n > 1 {
		return vio("output-file", "uniq with an output file operand writes files", "pipe the output instead")
	}
	return nil
}

func checkXxd(args []string, sandbox bool) error {
	if sandbox {
		return nil
	}
	// xxd [options] [infile [outfile]]
	n := 0
	for _, a := range nonFlags(args) {
		_ = a
		n++
	}
	if n > 1 {
		return vio("output-file", "xxd with an output file operand writes files", "pipe the output instead")
	}
	return nil
}

// checkTee: only /dev/null (and any file under a sandbox).
func checkTee(args []string, sandbox bool) error {
	if sandbox {
		return nil
	}
	for _, a := range nonFlags(args) {
		if a != "/dev/null" {
			return vio("file", "tee writes files; only /dev/null is allowed in readonly", "drop tee or write to /dev/null")
		}
	}
	return nil
}

// checkGzip allows listing, testing and decompressing to stdout.
func checkGzip(args []string, sandbox bool) error {
	if sandbox {
		return nil
	}
	if hasAny(args, "-l", "--list", "-t", "--test", "-c", "--stdout", "--to-stdout") {
		return nil
	}
	return vio("writes", "gzip/gunzip without -c, -l or -t writes files", "use gzip -c, -l or -t")
}

// checkTar allows listing only.
func checkTar(args []string, sandbox bool) error {
	for _, a := range args {
		switch {
		case a == "--list" || a == "-t":
			return noTarExec(args)
		case isCluster(a) && strings.Contains(a, "t") && !strings.ContainsAny(a, "xcruA"):
			return noTarExec(args)
		case len(a) > 1 && a[0] != '-' && !strings.Contains(a, "/") && !strings.Contains(a, ".") &&
			strings.Contains(a, "t") && !strings.ContainsAny(a, "xcruA") && isCluster("-"+a):
			return noTarExec(args) // old style: tar tzf x.tgz
		}
	}
	return vio("tar-mode", "tar is only allowed for listing (-t) in readonly", "use tar -tf archive")
}

func noTarExec(args []string) error {
	for _, a := range args {
		if strings.HasPrefix(a, "--to-command") || strings.HasPrefix(a, "--use-compress-program") ||
			a == "-I" || strings.HasPrefix(a, "--checkpoint-action") || strings.HasPrefix(a, "--info-script") ||
			a == "-F" || a == "--new-volume-script" || strings.HasPrefix(a, "--rmt-command") || strings.HasPrefix(a, "--rsh-command") {
			return vio("tar-exec", "tar "+a+" executes commands", "use tar -tf archive")
		}
	}
	return nil
}

// checkUnzip allows listing (-l, -Z, -t, -p).
func checkUnzip(args []string, sandbox bool) error {
	if hasAny(args, "-l", "-Z", "-t", "-p", "-v") && !hasAny(args, "-d", "-o") {
		return nil
	}
	if sandbox {
		return nil
	}
	return vio("unzip-mode", "unzip is only allowed for listing (-l, -Z, -t, -p) in readonly", "use unzip -l archive")
}

var awkBad = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`\bsystem\s*\(`), "system()"},
	{regexp.MustCompile(`\bENVIRON\b`), "ENVIRON"},
	{regexp.MustCompile(`\bgetline\b`), "getline"},
	{regexp.MustCompile(`\bfflush\b`), "fflush"},
	{regexp.MustCompile(`\|`), "a pipe (|)"},
	{regexp.MustCompile(`\bclose\s*\(`), "close()"},
	{regexp.MustCompile(`@(load|include|namespace)\b`), "@load/@include"},
	{regexp.MustCompile(`\bprintf?\b[^;}\n]*>`), "a print redirect (>)"},
	{regexp.MustCompile(`\bprintf?\b[^;}\n]*\(.*\)\s*>`), "a print redirect (>)"},
	{regexp.MustCompile(`/dev/(?:tcp|udp)/`), "network devices"},
}

func checkAwk(args []string, sandbox bool) error {
	var progs []string
	haveF := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-f" || a == "--file" || strings.HasPrefix(a, "--file="):
			haveF = true
		case a == "-i" || a == "--include" || a == "-l" || a == "--load" || a == "-E":
			return vio("awk-ext", "awk "+a+" loads code from files", "inline the program")
		case a == "-v" || a == "-F" || a == "-W" || a == "--assign":
			i++
		case a == "--":
			if !haveF && i+1 < len(args) {
				progs = append(progs, args[i+1])
			}
			return awkProgs(progs, haveF, sandbox)
		case strings.HasPrefix(a, "-") && a != "-":
		default:
			if !haveF && len(progs) == 0 {
				progs = append(progs, a)
			}
		}
	}
	return awkProgs(progs, haveF, sandbox)
}

func awkProgs(progs []string, haveF, sandbox bool) error {
	if haveF {
		return vio("script-file", "awk -f runs a program from a file that cannot be checked", "inline the program")
	}
	for _, p := range progs {
		if hasDyn(p) {
			return vio("dynamic-script", "awk program is built at run time and cannot be verified", "write the program literally")
		}
		for _, b := range awkBad {
			if sandbox && b.what == "a print redirect (>)" {
				continue
			}
			if b.re.MatchString(p) {
				if b.what == "a pipe (|)" && !pipeInCode(p) {
					continue
				}
				return vio("script", "awk program uses "+b.what+" which can run commands or write files", "simplify the awk program, or use mode standard")
			}
		}
	}
	return nil
}

// pipeInCode reports whether | occurs outside string literals and regex
// literals (/a|b/), so patterns do not trip the check.
func pipeInCode(p string) bool {
	inStr, inRe := false, false
	prev := byte(0) // previous non-space byte outside literals
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\':
			i++
		case inStr:
			inStr = c != '"'
		case inRe:
			inRe = c != '/'
		case c == '"':
			inStr = true
		case c == '/' && strings.IndexByte("\x00,(~!{;&|\n", prev) >= 0:
			inRe = true
		case c == '|':
			if i+1 < len(p) && p[i+1] == '|' {
				i++
				prev = '|'
				continue
			}
			return true
		}
		if c != ' ' && c != '\t' && !inStr && !inRe {
			prev = c
		}
	}
	return false
}

// checkDate refuses setting the clock (a bare positional operand sets it).
func checkDate(args []string, sandbox bool) error {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
			return vio("set", "date with a positional argument sets the clock", "use date +FORMAT")
		}
	}
	return nil
}

func checkSleep(args []string, sandbox bool) error {
	if len(args) != 1 || !isDuration(args[0]) {
		return vio("duration", "sleep needs one literal duration", "use sleep 5")
	}
	s := strings.TrimRight(args[0], "smhd")
	if s != args[0] && !strings.HasSuffix(args[0], "s") || len(s) > 3 {
		return vio("long", "sleep is limited to short literal durations in readonly", "use sleep <=30")
	}
	return nil
}

// checkSet only allows -e -u -x -o pipefail style option changes.
func checkSet(args []string, sandbox bool) error {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-o" || a == "+o" {
			if i+1 < len(args) && (args[i+1] == "pipefail" || args[i+1] == "errexit" || args[i+1] == "nounset") {
				i++
				continue
			}
			return vio("option", "set -o is limited to pipefail, errexit, nounset", "use set -o pipefail")
		}
		if (strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+")) && len(a) > 1 && strings.Trim(a[1:], "eux") == "" {
			continue
		}
		return vio("args", "set is limited to -e, -u, -x and -o pipefail in readonly", "use set -e")
	}
	return nil
}

func checkRead(args []string, sandbox bool) error {
	for _, a := range args {
		if dangerousAssign(a, "") || hasDyn(a) {
			return vio("var", "read into "+a+" is not allowed in readonly", "use another variable name")
		}
	}
	return nil
}

func checkUnset(args []string, sandbox bool) error {
	for _, a := range args {
		if a == "-f" || dangerousAssign(a, "") {
			return vio("var", "unset "+a+" is not allowed in readonly", "drop the unset")
		}
	}
	return nil
}
