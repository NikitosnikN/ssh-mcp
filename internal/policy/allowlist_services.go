package policy

// svcRemoteFlags make the systemd tools reach another host over ssh or mount
// a disk image; neither belongs in readonly.
var svcRemoteFlags = []string{"-H", "--host", "--image"}

// svcValFlags are systemd client flags that take a separate value; they are
// skipped when looking for the subcommand.
// servicesRules is the "services" category: systemd clients, service
// managers and logs. Only status-style subcommands are allowed.
var servicesRules = category("services",
	// DynOK: `systemctl status $unit` in loops; the verb must stay literal.
	Rule{Names: []string{"systemctl"}, BareOK: true, DynOK: true, Check: checkSystemdFlags, ValFlags: svcValFlags(), DenyFlags: svcRemoteFlags,
		Sub: []string{"status", "show", "cat", "list-units", "list-unit-files", "list-timers",
			"list-sockets", "list-dependencies", "list-jobs", "list-paths", "list-automounts",
			"list-machines", "is-active", "is-enabled", "is-failed", "is-system-running",
			"get-default", "show-environment"}},
	Rule{Names: []string{"journalctl"},
		DenyFlags: append([]string{"--vacuum-size", "--vacuum-time", "--vacuum-files", "--rotate",
			"--flush", "--relinquish-var", "--smart-relinquish-var", "--sync", "--setup-keys",
			"--update-catalog", "--force"}, svcRemoteFlags...),
		DenyUnlessSandbox: []string{"--cursor-file"},
		DenyUnbounded:     []string{"-f", "--follow"}},
	Rule{Names: []string{"service"}, Check: checkService},
	Rule{Names: []string{"loginctl"}, BareOK: true, Check: checkSystemdFlags, ValFlags: svcValFlags(), DenyFlags: svcRemoteFlags,
		Sub: []string{"list-sessions", "list-users", "list-seats", "show-session", "show-user",
			"show-seat", "session-status", "user-status", "seat-status"}},
	Rule{Names: []string{"systemd-analyze"}, BareOK: true, Check: checkSystemdFlags, ValFlags: svcValFlags(), DenyFlags: append([]string{"--generators"}, svcRemoteFlags...),
		Sub: []string{"blame", "critical-chain", "time", "verify", "plot", "dot", "dump",
			"security", "calendar", "timespan", "timestamp", "unit-paths", "cat-config", "syscall-filter"}},
	Rule{Names: []string{"timedatectl"}, BareOK: true, Check: checkSystemdFlags, ValFlags: svcValFlags(), DenyFlags: svcRemoteFlags,
		Sub: []string{"status", "show", "timesync-status", "show-timesync", "list-timezones"}},
	Rule{Names: []string{"hostnamectl"}, BareOK: true, Check: checkSystemdFlags, ValFlags: svcValFlags(), DenyFlags: svcRemoteFlags,
		Sub: []string{"status", "show"}},
	Rule{Names: []string{"localectl"}, BareOK: true, Check: checkSystemdFlags, ValFlags: svcValFlags(), DenyFlags: svcRemoteFlags,
		Sub: []string{"status", "show", "list-locales", "list-keymaps"}},
	Rule{Names: []string{"crontab"}, Check: checkCrontab},
	plain("atq"),
	Rule{Names: []string{"logrotate"}, DenyUnlessSandbox: []string{"-l", "--log", "-s", "--state"},
		DenyFlags: []string{"-m", "--mail"}, Check: checkLogrotate},
)
