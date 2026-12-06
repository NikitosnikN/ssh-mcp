package policy

import (
	"path"
	"strings"
)

// dlSub splits args into the first non-option word (the subcommand) and the
// words after it. Options listed in valued take the next word.
func dlSub(a []string, valued ...string) (string, []string) {
	for i := 0; i < len(a); i++ {
		x := a[i]
		switch {
		case x == "--":
			if i+1 < len(a) {
				return a[i+1], a[i+2:]
			}
			return "", nil
		case strings.HasPrefix(x, "-") && x != "-":
			if contains(valued, x) {
				i++
			}
		default:
			return x, a[i+1:]
		}
	}
	return "", nil
}

func dlRegisterSys() {
	for _, n := range []string{"shutdown", "reboot", "poweroff", "halt"} {
		dlRules[n] = dlPower
	}
	for _, n := range []string{"iptables", "ip6tables", "iptables-nft", "ip6tables-nft", "iptables-legacy", "ip6tables-legacy"} {
		dlRules[n] = dlIptables
	}
	for _, n := range []string{"iptables-restore", "ip6tables-restore"} {
		dlRules[n] = dlIptablesRestore
	}
	for _, n := range []string{"userdel", "deluser", "groupdel", "delgroup"} {
		dlRules[n] = dlAlways("account", "removes an account or group")
	}
	dlRules["systemctl"] = dlSystemctl
	dlRules["service"] = dlService
	dlRules["init"], dlRules["telinit"] = dlInit, dlInit
	dlRules["nft"] = dlNft
	dlRules["ufw"] = dlUfw
	dlRules["firewall-cmd"] = dlFirewalld
	dlRules["passwd"] = dlAlways("passwd", "changes or locks account credentials")
	dlRules["usermod"] = dlUsermod
	dlRules["crontab"] = dlCrontab
}

func dlPower(w *denyWalker, a []string) {
	if hasFlag(a, "--help") || w.cur == "shutdown" && hasFlag(a, "-c") {
		return
	}
	w.deny("power", w.cur+" stops or restarts the host", "confirm the downtime")
}

func dlInit(w *denyWalker, a []string) {
	if p := dlPos(a); len(p) > 0 && (p[0] == "0" || p[0] == "6") {
		w.deny("runlevel", w.cur+" "+p[0]+" halts or reboots the host", "confirm the downtime")
	}
}

// dlLockoutUnit reports units whose stop would cut the SSH session or the
// network.
func dlLockoutUnit(u string) bool {
	u = path.Base(strings.TrimSuffix(strings.TrimSuffix(u, ".service"), ".socket"))
	switch u {
	case "ssh", "sshd", "networking", "NetworkManager", "dropbear", "wpa_supplicant", "netplan":
		return true
	}
	return strings.HasPrefix(u, "network") || strings.HasPrefix(u, "systemd-network") || strings.HasPrefix(u, "ifup@")
}

func dlSystemctl(w *denyWalker, a []string) {
	sub, rest := dlSub(a, "-t", "--type", "-p", "--property", "-n", "--lines", "-o", "--output", "-H", "--host",
		"-M", "--machine", "-s", "--signal", "-S", "--state", "--root", "--kill-whom", "-k")
	switch sub {
	case "reboot", "poweroff", "halt", "kexec", "soft-reboot":
		w.deny("power", "systemctl "+sub+" stops or restarts the host", "confirm the downtime")
	case "isolate":
		if p := dlPos(rest); len(p) > 0 && (strings.HasPrefix(p[0], "rescue") || strings.HasPrefix(p[0], "emergency") ||
			strings.HasPrefix(p[0], "poweroff") || strings.HasPrefix(p[0], "reboot") || strings.HasPrefix(p[0], "halt")) {
			w.deny("isolate", "systemctl isolate "+p[0]+" stops services and may cut the session", "confirm")
		}
	case "stop", "disable", "mask", "kill":
		for _, u := range dlPos(rest, "-s", "--signal", "--kill-whom", "-t", "--type") {
			if dlLockoutUnit(u) {
				w.deny("lockout", "systemctl "+sub+" "+u+" can lock you out of the host", "use restart, or confirm")
				return
			}
		}
	}
}

func dlService(w *denyWalker, a []string) {
	p := dlPos(a)
	if len(p) >= 2 && p[1] == "stop" && dlLockoutUnit(p[0]) {
		w.deny("lockout", "service "+p[0]+" stop can lock you out of the host", "use restart, or confirm")
	}
}

func dlFlagIdx(a []string, f string) int {
	for i, x := range a {
		if x == f || isCluster(x) && len(f) == 2 && strings.Contains(x[1:], f[1:]) {
			return i
		}
	}
	return -1
}

func dlIptables(w *denyWalker, a []string) {
	if hasAny(a, "-F", "--flush") {
		w.deny("flush", w.cur+" -F removes all firewall rules", "confirm, or delete specific rules")
		return
	}
	if hasAny(a, "-X", "--delete-chain") {
		w.deny("flush", w.cur+" -X removes firewall chains", "confirm, or delete specific rules")
		return
	}
	if i := dlFlagIdx(a, "-P"); i >= 0 || hasFlag(a, "--policy") {
		for _, x := range a[max(i, 0):] {
			if x == "DROP" || x == "REJECT" {
				w.deny("policy-drop", w.cur+" -P "+x+" can block all traffic, including SSH", "confirm, or add an ACCEPT rule for SSH first")
				return
			}
		}
	}
}

func dlIptablesRestore(w *denyWalker, a []string) {
	if !hasAny(a, "-n", "--noflush", "-t", "--test") {
		w.deny("restore", w.cur+" replaces all firewall rules", "use --noflush, or confirm")
	}
}

func dlNft(w *denyWalker, a []string) {
	p := dlPos(a, "-f", "-I", "-i", "--file", "--includepath")
	if len(p) >= 2 && p[0] == "flush" && p[1] == "ruleset" {
		w.deny("flush-ruleset", "nft flush ruleset removes all firewall rules", "confirm, or delete specific rules")
	}
}

func dlUfw(w *denyWalker, a []string) {
	p := dlPos(a)
	switch {
	case len(p) >= 1 && (p[0] == "disable" || p[0] == "reset"):
		w.deny(p[0], "ufw "+p[0]+" removes the firewall protection or its rules", "confirm")
	case len(p) >= 2 && p[0] == "default" && (p[1] == "deny" || p[1] == "reject"):
		w.deny("default-deny", "ufw default "+p[1]+" can block SSH", "allow ssh first, or confirm")
	}
}

func dlFirewalld(w *denyWalker, a []string) {
	if hasFlag(a, "--panic-on") {
		w.deny("panic-on", "firewall-cmd --panic-on drops all traffic", "confirm")
	}
}

func dlUsermod(w *denyWalker, a []string) {
	if hasAny(a, "-L", "--lock", "-e", "--expiredate") {
		w.deny("lock", "usermod locks or expires an account", "confirm")
	}
}

func dlCrontab(w *denyWalker, a []string) {
	if hasFlag(a, "-r") {
		w.deny("remove", "crontab -r removes all scheduled jobs", "use crontab -e, or confirm")
	}
}

func dlSysctl(w *denyWalker, a []string) {
	write := hasAny(a, "-w", "--write")
	for _, x := range nonFlags(a) {
		if strings.Contains(x, "=") {
			write = true
		}
		if write && strings.HasPrefix(x, "kernel.") {
			w.deny("kernel", "sysctl changes the kernel parameter "+shorten(x), "confirm")
			return
		}
	}
}

func dlKill(w *denyWalker, a []string) {
	i := 0
	if len(a) > 0 && strings.HasPrefix(a[0], "-") && a[0] != "--" {
		if a[0] == "-s" || a[0] == "-n" || a[0] == "--signal" {
			i++
		}
		i++
	}
	for ; i < len(a); i++ {
		if a[i] == "1" || a[i] == "-1" {
			w.deny("init", "kill "+a[i]+" signals init or every process", "confirm")
			return
		}
	}
}

// dlTruncate confirms shrinking files under /etc, /boot and /var/log.
func dlTruncate(w *denyWalker, a []string) {
	size := ""
	for i, x := range a {
		switch {
		case x == "-s" && i+1 < len(a):
			size = a[i+1]
		case strings.HasPrefix(x, "-s") && len(x) > 2:
			size = x[2:]
		case strings.HasPrefix(x, "--size="):
			size = strings.TrimPrefix(x, "--size=")
		case x == "--size" && i+1 < len(a):
			size = a[i+1]
		}
	}
	if strings.Trim(size, "0KMGTPEZYBkmgtpezyb") != "" || strings.Trim(size, "KMGTPEZYBkmgtpezyb") == "" {
		return // not a plain zero size
	}
	for _, p := range dlPos(a, "-s", "--size", "-r", "--reference") {
		if dlSystemFile(p) {
			w.deny("system-file", "truncate shrinks "+shorten(p), "confirm, or use logrotate for logs")
			return
		}
	}
}

func dlSystemFile(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	c := path.Clean(p) + "/"
	for _, d := range []string{"/etc/", "/boot/", "/var/log/"} {
		if strings.HasPrefix(c, d) && c != d {
			return true
		}
	}
	return false
}

// dlTee: tee without -a truncates its targets like a > redirect.
func dlTee(w *denyWalker, a []string) {
	if hasAny(a, "-a", "--append") {
		return
	}
	for _, p := range nonFlags(a) {
		if why := dlRedirectRisk(p, true); why != "" {
			w.deny("truncate", "tee overwrites "+shorten(p)+" ("+why+")", "use tee -a, or confirm")
			return
		}
	}
}
