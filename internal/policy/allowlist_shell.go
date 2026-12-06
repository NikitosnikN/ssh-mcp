package policy

// shellRules holds safe shell builtins and trivial utilities.
var shellRules = category("shell",
	plain("echo", "true", "false", ":", "pwd", "cd", "test", "[",
		"seq", "expr", "which", "type", "whereis",
		"getconf", "tty", "arch"),
	Rule{Names: []string{"printf"}, DenyPrefix: []string{"-v"}},
	Rule{Names: []string{"date"}, DenyFlags: []string{"-s", "--set*"}, Check: checkDate},
	Rule{Names: []string{"sleep"}, Check: checkSleep},
	Rule{Names: []string{"set"}, Check: checkSet},
	Rule{Names: []string{"read"}, Check: checkRead},
	Rule{Names: []string{"unset"}, Check: checkUnset},
)
