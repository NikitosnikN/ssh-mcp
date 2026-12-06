package policy

// systemRules is the "system" category: host identity, processes, hardware
// and resource statistics. Everything here only reads state.
//
// Note: watch, nohup and friends are rejected by the wrapper handling in
// call.go before the rules are consulted; env (as a wrapper) is handled
// there too, so only printenv appears below.
var systemRules = category("system",
	plain("uptime", "whoami", "id", "groups", "w", "who", "users", "nproc",
		"lsb_release", "last", "lastb", "ps", "pgrep", "pidof", "pstree",
		"lscpu", "lsmem", "lspci", "lsusb", "lsmod", "modinfo", "lsns", "lslocks",
		"ipcs", "printenv", "locale", "hostid", "logname",
		"systemd-detect-virt"),
	Rule{Names: []string{"getent"}, Check: checkGetent},
	Rule{Names: []string{"sysctl"}, Check: checkSysctl,
		DenyFlags: []string{"-w", "-w*", "--write", "-p", "-p*", "--load*", "--system", "-f"}},
	Rule{Names: []string{"uname"}, DenyFlags: []string{"-S"}},
	Rule{Names: []string{"hostname"}, DenyFlags: []string{"-F", "--file", "-b", "--boot"}, Check: checkHostname},
	Rule{Names: []string{"lastlog"}, DenyFlags: []string{"-C", "--clear", "-S", "--set"}},
	Rule{Names: []string{"faillog"}, DenyFlags: []string{"-r", "--reset", "-m", "--maximum", "-l", "--lock-secs"}},
	Rule{Names: []string{"free"}, Check: checkFree},
	Rule{Names: []string{"vmstat"}, Check: sysIntervalCheck("Sp")},
	Rule{Names: []string{"iostat"}, Check: sysIntervalCheck("jg")},
	Rule{Names: []string{"mpstat"}, Check: sysIntervalCheck("PIo")},
	Rule{Names: []string{"pidstat"}, Check: sysIntervalCheck("pCGe")},
	Rule{Names: []string{"sar"}, DenyUnlessSandbox: []string{"-o"}, Check: sysIntervalCheck("fseiPnjIo")},
	Rule{Names: []string{"top"}, Check: checkTop},
	Rule{Names: []string{"dmesg"},
		DenyFlags:     []string{"-c", "--read-clear", "-C", "--clear", "-D", "--console-off", "-E", "--console-on", "-n", "--console-level"},
		DenyUnbounded: []string{"-w", "--follow", "-W", "--follow-new"}},
	Rule{Names: []string{"lsof"}, DenyUnbounded: []string{"-r", "+r*"}},
	Rule{Names: []string{"sensors"}, DenyFlags: []string{"-s", "--set"}},
	Rule{Names: []string{"dmidecode"}, DenyUnlessSandbox: []string{"--dump-file"}},
	Rule{Names: []string{"numactl"}, Check: checkNumactl},
	Rule{Names: []string{"ulimit"}, Check: checkUlimit},
)
