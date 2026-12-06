package policy

import (
	"strings"
)

// toolsOptName normalises "--Out", "-out" and "-out=x" to "out"; openssl,
// go and npm accept one or two leading dashes.
func toolsOptName(a string) string {
	if !strings.HasPrefix(a, "-") {
		return ""
	}
	name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
	return name
}

func toolsHas(args []string, names ...string) bool {
	for _, a := range args {
		if n := toolsOptName(a); n != "" && contains(names, n) {
			return true
		}
	}
	return false
}

// openssl options that write files, load code or read an untrusted config.
var (
	opensslWrites = []string{"out", "keyout", "sess_out", "keylogfile", "msgfile", "writerand",
		"CAcreateserial", "CAserial"}
	opensslCode = []string{"engine", "provider", "provider-path", "config", "ssl_config"}
)

// checkToolsOpenssl allows the inspection subcommands only. Their file
// outputs are refused unless a sandbox makes them harmless.
func checkToolsOpenssl(args []string, sandbox bool) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return vio("sub-required", "openssl needs a read-only subcommand (x509, s_client, version, ciphers, req, verify, crl)",
			"use openssl x509 -noout -in cert.pem -dates")
	}
	sub, rest := args[0], args[1:]
	for _, a := range rest {
		n := toolsOptName(a)
		if contains(opensslCode, n) {
			return vio("deny-flag:-"+n, "openssl -"+n+" loads code or configuration and is not allowed in readonly", "drop -"+n)
		}
		if contains(opensslWrites, n) && !sandbox {
			return vio("write-file:-"+n, "openssl -"+n+" writes a local file", "drop -"+n+" (output goes to stdout), or use mode standard")
		}
	}
	switch sub {
	case "version", "ciphers", "list", "verify":
		return nil
	case "x509", "crl":
		return opensslRequire(sub, rest, "noout")
	case "req":
		if toolsHas(rest, "new", "newkey", "x509", "key", "genkey", "keyout") {
			return vio("deny-flag:req-new", "openssl req -new/-newkey/-x509/-key generates keys or requests", "use openssl req -in file -noout -text")
		}
		return opensslRequire(sub, rest, "noout")
	case "s_client":
		if !toolsHas(rest, "connect") {
			return vio("require:-connect", "openssl s_client needs -connect host:port in readonly", "use openssl s_client -connect host:443 </dev/null")
		}
		return nil
	}
	return vio("sub:"+shorten(sub), "openssl "+shorten(sub)+" is not allowed in readonly (allowed: x509, s_client, version, ciphers, req, verify, crl, list)",
		"use mode standard for key and certificate generation")
}

func opensslRequire(sub string, rest []string, opt string) error {
	if !toolsHas(rest, opt) {
		return vio("require:-"+opt, "openssl "+sub+" needs -"+opt+" in readonly", "add -"+opt)
	}
	return nil
}

// checkToolsSSHKeygen allows fingerprinting (-l) and known_hosts lookups
// (-F), with -f/-E/-v/-B. Everything else generates, signs or edits keys.
func checkToolsSSHKeygen(args []string, _ bool) error {
	o := netParse(args, "fEF")
	if bad := o.badShort("lFfEvB"); bad != "" || len(o.long) > 0 {
		if bad == "" {
			bad = "long options"
		}
		return vio("deny-flag:"+bad, "ssh-keygen "+bad+" generates, edits or signs keys; only -l and -F are allowed", "use ssh-keygen -lf key.pub")
	}
	if !o.seen['l'] && !o.seen['F'] {
		return vio("require:-l", "ssh-keygen needs -l (fingerprint) or -F (known_hosts lookup) in readonly", "use ssh-keygen -lf key.pub")
	}
	return nil
}

// checkToolsSshd allows the config test modes only; sshd without them
// starts a daemon.
func checkToolsSshd(args []string, _ bool) error {
	o := netParse(args, "fCo")
	if bad := o.badShort("Ttfco46qC"); bad != "" || len(o.long) > 0 || len(o.pos) > 0 {
		if bad == "" {
			bad = "extra arguments"
		}
		return vio("deny-flag:"+bad, "sshd "+bad+" is not allowed in readonly; only the test modes -T and -t are", "use sshd -T")
	}
	if !o.seen['T'] && !o.seen['t'] {
		return vio("require:-T", "sshd needs -T or -t in readonly (without them it starts a server)", "use sshd -T")
	}
	return nil
}

// checkToolsNginx allows -t/-T/-v/-V. -g injects directives and -s signals
// the running server, so they are refused.
func checkToolsNginx(args []string, _ bool) error {
	o := netParse(args, "cpg")
	if bad := o.badShort("tTvVhcpq?"); bad != "" || len(o.long) > 0 || len(o.pos) > 0 {
		if bad == "" {
			bad = "extra arguments"
		}
		return vio("deny-flag:"+bad, "nginx "+bad+" is not allowed in readonly (-g and -s change or signal the server)", "use nginx -t or nginx -T")
	}
	if !o.seen['t'] && !o.seen['T'] && !o.seen['v'] && !o.seen['V'] {
		return vio("require:-t", "nginx needs -t, -T, -v or -V in readonly (without them it starts a server)", "use nginx -t")
	}
	return nil
}

// checkToolsApachectl allows config tests and listings. Every control verb
// (start, stop, graceful, -k ...) is refused, as is a bare call.
func checkToolsApachectl(args []string, _ bool) error {
	found := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "configtest" || a == "-h":
			found = true
		case a == "-D" || a == "-f" || a == "-d":
			i++
		case len(a) > 2 && (a[:2] == "-D" || a[:2] == "-f" || a[:2] == "-d"):
		case isCluster(a) && strings.Trim(a[1:], "StvVMlL") == "":
			found = true
		default:
			return vio("deny-arg:"+shorten(a), "apachectl "+shorten(a)+" is not allowed in readonly (allowed: -S, -t, configtest, -v, -V, -M, -l, -L)",
				"use apachectl -S or apachectl configtest")
		}
	}
	if !found {
		return vio("require:-t", "apachectl needs -S, -t, configtest, -v or -M in readonly", "use apachectl configtest")
	}
	return nil
}

// toolsExactArgs builds a check for runtimes that may only print versions
// or info: every argument must be in ok and at least one is required.
func toolsExactArgs(cmd, suggestion string, ok ...string) CheckFunc {
	return func(args []string, _ bool) error {
		for _, a := range args {
			if !contains(ok, a) {
				return vio("deny-arg:"+shorten(a), cmd+" "+shorten(a)+" would run code; only "+strings.Join(ok, ", ")+" are allowed in readonly", suggestion)
			}
		}
		if len(args) == 0 {
			return vio("require:"+ok[0], cmd+" without arguments starts an interpreter or runs code", suggestion)
		}
		return nil
	}
}

var (
	checkToolsPHP    = toolsExactArgs("php", "use php -v or php -m", "-v", "-m", "-i", "-n", "--version", "--modules", "--info", "--ini", "-h", "--help")
	checkToolsNode   = toolsExactArgs("node", "use node -v", "-v", "--version")
	checkToolsPython = toolsExactArgs("python", "use python3 --version", "-V", "-VV", "--version", "-h", "--help")
	checkToolsJava   = toolsExactArgs("java", "use java -version", "-version", "--version", "-fullversion", "--list-modules")
)
