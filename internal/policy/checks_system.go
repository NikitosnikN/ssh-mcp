package policy

import (
	"strconv"
	"strings"
)

// sysPositional returns non-flag arguments, skipping the values of the
// short flags in valShort (also when the flag ends a cluster like -xp).
func sysPositional(args []string, valShort string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return append(out, args[i+1:]...)
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-") && a != "-":
			if isCluster(a) && strings.IndexByte(valShort, a[len(a)-1]) >= 0 {
				i++
			}
		default:
			out = append(out, a)
		}
	}
	return out
}

// sysIntervalCheck guards the "tool [opts] interval [count]" family
// (vmstat, iostat, mpstat, pidstat, sar). An interval without a count
// reports forever, so a bounded literal count is required.
func sysIntervalCheck(valShort string) CheckFunc {
	return func(args []string, sandbox bool) error {
		pos := sysPositional(args, valShort)
		n := len(pos)
		if n == 0 || !isNumber(pos[n-1]) {
			return nil // single report
		}
		if n < 2 || !isNumber(pos[n-2]) {
			return vio("unbounded", "an interval without a count reports forever", "add a count, e.g. 1 5")
		}
		iv, _ := strconv.ParseFloat(pos[n-2], 64)
		cnt, _ := strconv.ParseFloat(pos[n-1], 64)
		if cnt < 1 || iv > 60 || cnt > 60 || iv*cnt > 300 {
			return vio("long-sample", "sampling is limited to count 1-60, interval <= 60s and 300s in total in readonly", "use e.g. 1 5")
		}
		return nil
	}
}

// checkFree: -s repeats forever unless -c limits it.
func checkFree(args []string, sandbox bool) error {
	if hasAny(args, "-s", "--seconds") && !hasAny(args, "-c", "--count") {
		return vio("unbounded", "free -s repeats forever without -c", "add -c 3")
	}
	return nil
}

// sysFlagNumber finds the numeric value of a short flag (-n 5, -n5, -bn5).
func sysFlagNumber(args []string, c byte) (float64, bool) {
	for i, a := range args {
		if a == "--" {
			break
		}
		if !isCluster(a) {
			continue
		}
		k := strings.IndexByte(a, c)
		if k < 0 {
			continue
		}
		v := a[k+1:]
		if v == "" && i+1 < len(args) {
			v = args[i+1]
		}
		if isNumber(v) {
			f, _ := strconv.ParseFloat(v, 64)
			return f, true
		}
		return 0, false
	}
	return 0, false
}

// checkTop allows only bounded batch mode.
func checkTop(args []string, sandbox bool) error {
	if !hasFlag(args, "-b") {
		return vio("batch", "top is interactive; only batch mode is allowed in readonly", "use top -b -n 1")
	}
	n, ok := sysFlagNumber(args, 'n')
	if !ok {
		return vio("count", "top -b needs a literal -n count, otherwise it never ends", "use top -b -n 1")
	}
	if n < 1 || n > 20 {
		return vio("count", "top -n is limited to 1-20 in readonly", "use top -b -n 1")
	}
	return nil
}

// checkHostname refuses setting the host name (a positional operand sets it).
func checkHostname(args []string, sandbox bool) error {
	if len(nonFlags(args)) > 0 {
		return vio("set", "hostname with an operand sets the host name", "use hostname without arguments")
	}
	return nil
}

// checkNumactl allows only the reporting options; anything else runs a
// command under a NUMA policy.
func checkNumactl(args []string, sandbox bool) error {
	if len(args) == 0 {
		return vio("args", "numactl needs -H or -s in readonly", "use numactl -H")
	}
	for _, a := range args {
		switch a {
		case "-H", "--hardware", "-s", "--show":
		default:
			return vio("args", "numactl is only allowed with -H/--hardware or -s/--show in readonly", "use numactl -H")
		}
	}
	return nil
}

// checkUlimit allows reading limits only (setting one is a positional value).
func checkUlimit(args []string, sandbox bool) error {
	if len(nonFlags(args)) > 0 {
		return vio("set", "ulimit with a value changes limits", "use ulimit -a")
	}
	return nil
}

// checkGetent refuses the shadow databases, which hold password hashes.
func checkGetent(args []string, sandbox bool) error {
	for _, a := range nonFlags(args) {
		if a == "shadow" || a == "gshadow" {
			return vio("sensitive", "getent "+a+" exposes password hashes", "use getent passwd or getent group")
		}
	}
	return nil
}

// checkSysctl: a key=value operand writes the setting.
func checkSysctl(args []string, sandbox bool) error {
	for _, a := range nonFlags(args) {
		if strings.Contains(a, "=") {
			return vio("write", "sysctl key=value changes kernel parameters", "use sysctl KEY or sysctl -a")
		}
	}
	return nil
}
