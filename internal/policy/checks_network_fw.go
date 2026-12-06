package policy

import "strings"

// checkNetIptables allows listing only: a combination of -L/-S with
// -n -v -x --line-numbers -t TABLE -w.
func checkNetIptables(args []string, _ bool) error {
	list := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
		case strings.HasPrefix(a, "--"):
			name, _, hasVal := strings.Cut(a, "=")
			switch name {
			case "--list", "--list-rules", "--version", "--help":
				list = true
			case "--numeric", "--verbose", "--exact", "--line-numbers", "--wait", "--ipv4", "--ipv6":
			case "--table":
				if !hasVal {
					i++
				}
			default:
				return vio("deny-flag:"+name, "iptables "+name+" can change the firewall; only listing is allowed", "use iptables -L -n -v or iptables -S")
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for j := 1; j < len(a); j++ {
				switch c := a[j]; c {
				case 'L', 'S', 'V':
					list = true
				case 'n', 'v', 'x', '4', '6':
				case 't':
					if a[j+1:] == "" {
						i++
					}
					j = len(a)
				case 'w':
					if a[j+1:] == "" && i+1 < len(args) && isNumber(args[i+1]) {
						i++
					}
					j = len(a)
				default:
					return vio("deny-flag:-"+string(rune(c)), "iptables -"+string(rune(c))+" can change the firewall; only listing is allowed",
						"use iptables -L -n -v or iptables -S")
				}
			}
		}
	}
	if !list {
		return vio("list-required", "iptables without -L or -S is not a read in readonly", "use iptables -L -n -v or iptables -S")
	}
	return nil
}

// checkNetNft: a ';' lets nft run several commands from one invocation.
func checkNetNft(args []string, _ bool) error {
	for _, a := range args {
		if strings.ContainsAny(a, ";\n") {
			return vio("multi-command", "nft with ';' can chain commands that change the ruleset", "use one nft list command")
		}
	}
	return netNoDynFlag(args, false)
}

var (
	netFwdPrefix = []string{"--list-", "--get-", "--query-", "--info-"}
	netFwdAction = []string{"--state", "--version", "--check-config"}
	netFwdScope  = []string{"--zone", "--permanent", "--policy", "--quiet", "--ipset", "--service",
		"--icmptype", "--helper", "--direct", "--help"}
)

// checkNetFirewalld requires a --list-*, --get-*, --query-*, --info-* or
// --state action and refuses every other option; non-option words are
// values of --zone and friends.
func checkNetFirewalld(args []string, _ bool) error {
	action := false
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, _, _ := strings.Cut(a, "=")
		switch {
		case contains(netFwdAction, name):
			action = true
		case contains(netFwdScope, name):
		case netHasPrefix(name, netFwdPrefix):
			action = true
		default:
			return vio("deny-flag:"+name, "firewall-cmd "+name+" is not a read-only option; only --list-*, --get-*, --query-*, --info-* and --state are allowed",
				"use firewall-cmd --list-all")
		}
	}
	if !action {
		return vio("action-required", "firewall-cmd needs a --list-*, --get-*, --query-* or --state action in readonly", "use firewall-cmd --list-all")
	}
	return nil
}

func netHasPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
