package policy

import "strings"

// checkService allows `service --status-all` and `service NAME status`.
// NAME must be a plain literal: sysv `service` resolves it as a path under
// /etc/init.d, so slashes and run-time parts are refused.
func checkService(args []string, sandbox bool) error {
	if len(args) == 1 && args[0] == "--status-all" {
		return nil
	}
	if len(args) == 2 && args[1] == "status" && args[0] != "" &&
		!strings.HasPrefix(args[0], "-") && !strings.Contains(args[0], "/") && !hasDyn(args[0]) {
		return nil
	}
	return vio("args", "service is only allowed as `service --status-all` or `service NAME status` in readonly",
		"use service NAME status, or systemctl status NAME")
}

// checkCrontab allows listing: `crontab -l [-u USER]`.
func checkCrontab(args []string, sandbox bool) error {
	list := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-l":
			list = true
		case "-u":
			i++
			if i >= len(args) || strings.HasPrefix(args[i], "-") {
				return vio("args", "crontab -u needs a user name", "use crontab -l -u USER")
			}
		default:
			return vio("args", "crontab "+shorten(args[i])+" can edit or replace the crontab; only -l is allowed in readonly", "use crontab -l")
		}
	}
	if !list {
		return vio("require:-l", "crontab without -l reads a new crontab from stdin or a file", "use crontab -l")
	}
	return nil
}

// checkLogrotate: only the dry run (-d/--debug) makes no changes.
func checkLogrotate(args []string, sandbox bool) error {
	if !hasAny(args, "-d", "--debug") {
		return vio("require:-d", "logrotate rotates logs unless run with -d (debug, no changes)", "use logrotate -d /etc/logrotate.conf")
	}
	return nil
}

// Flags accepted by the systemd clients in readonly. Anything else is
// refused: a value-taking flag that is not known could swallow or hide the
// real verb (systemctl --preset-mode status restart x).
const (
	svcShortFlags = "alrqhtpnoM" // -t -p -n -o -M take a value
	svcShortVal   = "tpnoM"
	svcLongFlags  = " all full failed recursive reverse after before plain no-pager no-legend " +
		"no-ask-password user system global value show-types quiet version help " +
		"with-dependencies no-warn offline table order require "
	svcLongVal = " type state property lines output machine root json timestamp threshold " +
		"iterations fuzz unit profile from-pattern to-pattern base-time image-policy "
)

var svcValFlagList = func() []string {
	var out []string
	for _, c := range svcShortVal {
		out = append(out, "-"+string(c))
	}
	for _, n := range strings.Fields(svcLongVal) {
		out = append(out, "--"+n)
	}
	return out
}()

// svcValFlags returns the flags that consume a separate value, for locating
// the subcommand.
func svcValFlags() []string { return svcValFlagList }

func checkSystemdFlags(args []string, sandbox bool) error {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return nil
		case strings.HasPrefix(a, "--"):
			name, _, hasVal := strings.Cut(a[2:], "=")
			switch {
			case strings.Contains(svcLongVal, " "+name+" "):
				if !hasVal {
					i++
				}
			case strings.Contains(svcLongFlags, " "+name+" "):
			default:
				return vio("flag:"+a, "flag "+shorten(a)+" is not allowed in readonly (unknown or state-changing)", "use a plain read-only subcommand with --no-pager")
			}
		case strings.HasPrefix(a, "-") && a != "-":
			for j := 1; j < len(a); j++ {
				c := a[j]
				if strings.IndexByte(svcShortFlags, c) < 0 {
					return vio("flag:-"+string(c), "flag -"+string(c)+" is not allowed in readonly (unknown or state-changing)", "use a plain read-only subcommand")
				}
				if strings.IndexByte(svcShortVal, c) >= 0 {
					if j == len(a)-1 {
						i++
					}
					break
				}
			}
		}
	}
	return nil
}
