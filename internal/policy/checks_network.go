package policy

import (
	"fmt"
	"strconv"
	"strings"
)

// netNoDynFlag refuses options whose name has a run-time part (--out$x): they
// could expand to a denied flag. A run-time value (--header=$x) is fine.
func netNoDynFlag(args []string, _ bool) error {
	for _, a := range args {
		if a == "--" {
			return nil
		}
		name, _, _ := strings.Cut(a, "=")
		if strings.HasPrefix(a, "-") && hasDyn(name) {
			return vio("dynamic-flag", "option "+shorten(name)+" is built at run time and cannot be verified", "write the option literally")
		}
	}
	return nil
}

// netOpts is a loose option parse shared by ping, mtr, ssh-keygen, sshd...
type netOpts struct {
	seen map[byte]bool       // short option letters present (clusters expanded)
	vals map[byte][]string   // values of value-taking short options
	long map[string][]string // --name -> values ("" when none)
	pos  []string
}

// netParse understands clusters (-rwc10, -c 5), --name=value and --name value
// for the names in valLong.
func netParse(args []string, valShort string, valLong ...string) netOpts {
	o := netOpts{seen: map[byte]bool{}, vals: map[byte][]string{}, long: map[string][]string{}}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			o.pos = append(o.pos, args[i+1:]...)
			return o
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a, "=")
			if !hasVal && contains(valLong, name) && i+1 < len(args) {
				i++
				val = args[i]
			}
			o.long[name] = append(o.long[name], val)
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				c := a[j]
				o.seen[c] = true
				if strings.IndexByte(valShort, c) >= 0 {
					v := a[j+1:]
					if v == "" && i+1 < len(args) {
						i++
						v = args[i]
					}
					o.vals[c] = append(o.vals[c], v)
					break
				}
			}
		default:
			o.pos = append(o.pos, a)
		}
	}
	return o
}

// badShort returns the first short option outside allowed ("" when fine).
func (o netOpts) badShort(allowed string) string {
	for c := 0; c < 256; c++ {
		if o.seen[byte(c)] && strings.IndexByte(allowed, byte(c)) < 0 {
			return "-" + string(rune(c))
		}
	}
	return ""
}

func (o netOpts) hasLong(names ...string) bool {
	for _, n := range names {
		if _, ok := o.long[n]; ok {
			return true
		}
	}
	return false
}

// netCount validates a mandatory literal count in 1..max.
func netCount(cmd string, vals []string, max int) error {
	if len(vals) == 0 {
		return vio("count-required", cmd+" needs a packet/cycle count in readonly so it ends by itself", "add -c 3")
	}
	for _, v := range vals {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return vio("count-invalid", cmd+": the count must be a literal positive number, got "+shorten(v), "use e.g. -c 3")
		}
		if n > max {
			return vio("count-too-large", fmt.Sprintf("%s count %d exceeds the readonly limit of %d", cmd, n, max),
				fmt.Sprintf("use -c %d or less", max))
		}
	}
	return nil
}

func checkNetPing(args []string, _ bool) error {
	o := netParse(args, "cWwiIsStQpMmFTlNe", "--count")
	return netCount("ping", append(o.vals['c'], o.long["--count"]...), 10)
}

func checkNetMtr(args []string, _ bool) error {
	o := netParse(args, "cifmsaBQPoFZLSG", "--report-cycles")
	if !o.seen['r'] && !o.seen['w'] && !o.hasLong("--report", "--report-wide") {
		return vio("report-required", "mtr needs report mode (-r) in readonly; interactive mode never ends", "use mtr -r -c 5 host")
	}
	return netCount("mtr", append(o.vals['c'], o.long["--report-cycles"]...), 30)
}

var (
	netIPNoVal = []string{"-4", "-6", "-0", "-B", "-D", "-I", "-M", "-a", "-all", "-br", "-brief", "-c", "-color",
		"-d", "-details", "-h", "-human", "-human-readable", "-iec", "-j", "-json", "-o", "-oneline", "-p",
		"-pretty", "-r", "-resolve", "-s", "-stats", "-statistics", "-t", "-timestamp", "-ts", "-tshort",
		"-N", "-Numeric", "-echo", "-V", "-Version"}
	netIPVal     = []string{"-f", "-family", "-l", "-loops", "-n", "-netns", "-rc", "-rcvbuf"}
	netIPObjects = []string{"address", "addrlabel", "link", "route", "neighbor", "neighbour", "neigh", "rule",
		"maddress", "mroute", "mrule", "netns", "nexthop", "tcp_metrics", "tcpmetrics", "vrf", "stats", "netconf"}
	// Every verb here only reads, whatever the object.
	netIPVerbs = []string{"show", "list", "lst", "ls", "get", "identify", "pids", "list-id", "help"}
)

// checkNetIP allows `ip [read-only options] OBJECT [show|list|get ...]`.
// iproute2 accepts abbreviated objects (ip a), so any prefix of an allowed
// object passes; verbs must be spelled out, because "a" could mean "add".
func checkNetIP(args []string, _ bool) error {
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i], "-") && args[i] != "-"; i++ {
		name, _, _ := strings.Cut("-"+strings.TrimLeft(args[i], "-"), "=")
		switch {
		case contains(netIPNoVal, name):
		case contains(netIPVal, name):
			i++
		default:
			return vio("deny-flag:"+args[i], "ip "+args[i]+" is not a read-only option", "use -s, -br, -j, -4 or -6")
		}
	}
	if i >= len(args) {
		return nil
	}
	obj := args[i]
	known := false
	for _, o := range netIPObjects {
		if obj != "" && strings.HasPrefix(o, obj) {
			known = true
		}
	}
	if !known {
		return vio("deny-object:"+shorten(obj), "ip "+shorten(obj)+" is not a read-only ip object (monitor, xfrm, tunnel... are not allowed)",
			"use ip addr, link, route, neigh or rule")
	}
	if i+1 < len(args) && !contains(netIPVerbs, args[i+1]) {
		verb := shorten(args[i+1])
		return vio("deny-verb:"+verb, fmt.Sprintf("ip %s %s changes network state or is not a plain read; only show/list/get are allowed", obj, verb),
			"use ip "+obj+" show")
	}
	return nil
}

// checkNetIfconfig serves ifconfig and iwconfig: only display, optionally
// for one interface. Anything else (eth0 up, eth0 1.2.3.4, -promisc) changes it.
func checkNetIfconfig(args []string, _ bool) error {
	n := 0
	for _, a := range args {
		switch {
		case contains([]string{"-a", "-s", "-v", "-V", "-h", "--version", "--help"}, a):
		case strings.HasPrefix(a, "-"):
			return vio("deny-flag:"+a, "ifconfig/iwconfig "+a+" changes interface settings", "use ifconfig [-a] [interface] or ip -br a")
		default:
			n++
		}
	}
	if n > 1 {
		return vio("modify", "ifconfig/iwconfig with more than an interface name changes the configuration", "use ifconfig [-a] [interface]")
	}
	return nil
}

// checkNetRoute: display only; add/del/flush are positionals.
func checkNetRoute(args []string, _ bool) error {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-A" || a == "--family" {
			i++ // address family value
			continue
		}
		if !strings.HasPrefix(a, "-") {
			return vio("modify", "route "+shorten(a)+" changes the routing table", "use route -n or ip route show")
		}
	}
	return nil
}

var netEthLong = []string{"--driver", "--statistics", "--dump-regs", "--register-dump", "--eeprom-dump",
	"--module-info", "--dump-module-eeprom", "--json", "--help", "--version"}

// checkNetEthtool is an allowlist of display options; ethtool uses the
// capital letter for the setter of most lowercase readers (-k/-K).
func checkNetEthtool(args []string, _ bool) error {
	pos, opts := 0, 0
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			pos++
		} else {
			opts++
		}
	}
	// The bare form "ethtool IFACE keyword value..." may be a setter.
	if opts == 0 && pos > 1 {
		return vio("modify", "ethtool with extra words after the interface changes settings", "use ethtool IFACE")
	}
	for _, a := range args {
		name, _, _ := strings.Cut(a, "=")
		switch {
		case !strings.HasPrefix(a, "-"):
		case strings.HasPrefix(a, "--"):
			ok := contains(netEthLong, name) || strings.HasPrefix(name, "--show-") ||
				(strings.HasPrefix(name, "--get-") && name != "--get-dump")
			if !ok {
				return vio("deny-flag:"+name, "ethtool "+name+" is not a known read-only option", "use ethtool IFACE, -i, -S, -k or -g")
			}
		case len(a) == 2 && strings.Contains("iSkgacdlmPTxnuehjV", a[1:]):
		default:
			return vio("deny-flag:"+a, "ethtool "+a+" is not a known read-only option", "use ethtool IFACE, -i, -S, -k or -g")
		}
	}
	return nil
}

var nmcliVal = []string{"-f", "--fields", "-m", "--mode", "-c", "--colors", "-e", "--escape", "-w", "--wait", "-g", "--get-values"}

// checkNetNmcli allows the display commands of general, networking, radio,
// connection and device.
func checkNetNmcli(args []string, _ bool) error {
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			pos = append(pos, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "-") && a != "-":
			if contains(nmcliVal, a) {
				i++
			}
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) == 0 {
		return nil
	}
	obj := ""
	for _, o := range []string{"general", "networking", "radio", "connection", "device", "agent", "monitor"} {
		if strings.HasPrefix(o, pos[0]) {
			obj = o
			break
		}
	}
	rest := pos[1:]
	var cmd string
	if len(rest) > 0 {
		cmd = rest[0]
	}
	ok := false
	switch obj {
	case "general":
		ok = len(rest) == 0 || len(rest) == 1 && contains([]string{"status", "permissions", "hostname", "logging"}, cmd)
	case "networking":
		ok = len(rest) == 0 || len(rest) == 1 && cmd == "connectivity"
	case "radio":
		ok = len(rest) == 0 || len(rest) == 1 && contains([]string{"all", "wifi", "wwan"}, cmd)
	case "connection":
		ok = len(rest) == 0 || cmd != "" && strings.HasPrefix("show", cmd)
	case "device":
		ok = len(rest) == 0 || cmd == "status" || cmd == "show" ||
			(cmd == "lldp" || cmd == "wifi") && (len(rest) == 1 || rest[1] == "list")
	}
	if !ok {
		shown := shorten(pos[0])
		if len(pos) > 1 {
			shown += " " + shorten(pos[1])
		}
		return vio("sub:"+shown, "nmcli "+shown+" is not a read-only nmcli command",
			"use nmcli general status, device status, device show or connection show")
	}
	return nil
}
