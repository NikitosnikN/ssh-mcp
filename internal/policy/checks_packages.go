package policy

import "strings"

// dpkgOps are the read-only dpkg actions.
var dpkgOps = []string{"-l", "--list", "-L", "--listfiles", "-S", "--search", "-s", "--status",
	"-p", "--print-avail", "-V", "--verify", "-C", "--audit", "-c", "--contents", "-I", "--info",
	"--get-selections", "--print-architecture", "--print-foreign-architectures",
	"--compare-versions", "--version", "--help"}

// checkDpkg requires one of the read-only actions; every other dpkg action
// installs, removes or reconfigures packages.
func checkDpkg(args []string, sandbox bool) error {
	for _, a := range args {
		if a == "--" {
			break
		}
		if contains(dpkgOps, a) {
			return nil
		}
	}
	return vio("dpkg-op", "dpkg is only allowed for queries in readonly (-l, -L, -S, -s, --get-selections, --print-architecture)",
		"use dpkg -l, dpkg -L PKG or dpkg-query -W")
}

// checkRPM allows queries (-q...) and verification (-V) only. Macro
// expansion can run shell commands, so %( and %{expand/lua} are refused.
func checkRPM(args []string, sandbox bool) error {
	query := false
	for _, a := range args {
		if a == "--" {
			break
		}
		switch {
		case a == "--query" || a == "--verify" || a == "--version" || a == "--showrc":
			query = true
		case isCluster(a) && (a[1] == 'q' || a[1] == 'V'):
			query = true
		}
		if strings.Contains(a, "%(") || strings.Contains(a, "%{expand") || strings.Contains(a, "%{lua") || strings.Contains(a, "%{shrink") {
			return vio("macro", "rpm argument with a macro expansion can run commands", "use a plain query format such as --qf '%{NAME}'")
		}
	}
	if !query {
		return vio("rpm-op", "rpm is only allowed for queries (-q...) and verification (-V) in readonly", "use rpm -qa, rpm -qi PKG or rpm -ql PKG")
	}
	return nil
}

// checkPacman allows the query operation (-Q...) only.
func checkPacman(args []string, sandbox bool) error {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--query" || isCluster(a) && a[1] == 'Q' {
			return nil
		}
	}
	return vio("pacman-op", "pacman is only allowed for queries (-Q...) in readonly", "use pacman -Q, -Qi PKG or -Ql PKG")
}

// goFlag normalizes a go flag: "--mod=mod" -> ("mod", "mod").
func goFlag(a string) (name, val string, ok bool) {
	if !strings.HasPrefix(a, "-") || a == "-" || a == "--" {
		return "", "", false
	}
	a = strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
	name, val, _ = strings.Cut(a, "=")
	return name, val, true
}

// checkGo guards `go env` (-w/-u write the go env file) and `go list`
// (flags that compile, run tools or rewrite go.mod).
func checkGo(args []string, sandbox bool) error {
	pos := positional(args, nil, 1)
	if len(pos) == 0 {
		return nil
	}
	sub := pos[0]
	for i, a := range args {
		name, val, ok := goFlag(a)
		if !ok {
			continue
		}
		switch {
		case sub == "env" && (name == "w" || name == "u"):
			return vio("deny-flag:-"+name, "go env -"+name+" writes the go environment file", "use go env or go env VAR")
		case sub != "list":
		case name == "export" || name == "compiled" || name == "toolexec" || name == "exec" || name == "modfile":
			return vio("deny-flag:-"+name, "go list -"+name+" compiles code or runs tools", "use go list without -"+name)
		case name == "work" && !sandbox:
			return vio("deny-flag:-work", "go list -work keeps a temporary directory on the host", "drop -work")
		case name == "mod" && (val == "mod" || val == "" && i+1 < len(args) && args[i+1] == "mod"):
			return vio("deny-flag:-mod", "go list -mod=mod may rewrite go.mod and go.sum", "use -mod=readonly")
		}
	}
	return nil
}
