package policy

// networkRules is the "network" category: inspection of interfaces, routes,
// sockets, DNS and firewalls, plus bounded probes and curl/wget reads.
// Network reads are fine in readonly; anything that reconfigures the host
// network or firewall is not.
var networkRules = category("network",
	Rule{Names: []string{"ip"}, DynOK: true, Check: checkNetIP},
	Rule{Names: []string{"ss"}, DenyFlags: []string{"-K", "--kill"},
		DenyUnlessSandbox: []string{"-D", "--diag*"}, DenyUnbounded: []string{"-E", "--events"}},
	Rule{Names: []string{"netstat"}, DenyUnbounded: []string{"-c", "--continuous"}},
	Rule{Names: []string{"ifconfig", "iwconfig"}, Check: checkNetIfconfig},
	Rule{Names: []string{"route"}, Check: checkNetRoute},
	Rule{Names: []string{"arp"}, DenyFlags: []string{"-s", "-S", "-d", "-f", "--set", "--delete", "--file*"}},
	Rule{Names: []string{"ethtool"}, Check: checkNetEthtool,
		DenyFlags: []string{"-s", "-K", "-G", "-A", "-C", "-E", "-L", "-W", "-f", "-r", "-p", "-t",
			"--change", "--features", "--offload", "--pause", "--coalesce", "--flash", "--set-*"}},
	Rule{Names: []string{"nmcli"}, Check: checkNetNmcli, DenyFlags: []string{"-s", "--show-secrets"}},

	// Probes. ping and mtr are bounded by a mandatory packet/cycle count.
	Rule{Names: []string{"ping", "ping6"}, Check: checkNetPing,
		DenyFlags: []string{"-f", "--flood", "-l", "--preload", "-b", "--broadcast"}},
	plain("traceroute", "traceroute6", "tracepath", "tracepath6"),
	Rule{Names: []string{"mtr"}, Check: checkNetMtr, DenyFlags: []string{"-t", "--curses", "-g", "--gtk"}},
	plain("dig", "nslookup", "host"),
	Rule{Names: []string{"resolvectl"}, BareOK: true,
		Sub:      []string{"status", "query", "statistics", "show-cache", "show-server-state", "service", "openpgp", "tlsa"},
		ValFlags: []string{"-i", "--interface", "-p", "--protocol", "-t", "--type", "-c", "--class"},
		// -H/-M run the command on another host or container.
		DenyFlags: []string{"-H", "--host*", "-M", "--machine*"}},
	// Firewalls: listing only.
	Rule{Names: []string{"iptables", "ip6tables", "iptables-nft", "ip6tables-nft",
		"iptables-legacy", "ip6tables-legacy"}, Check: checkNetIptables},
	Rule{Names: []string{"iptables-save", "ip6tables-save", "iptables-nft-save", "ip6tables-nft-save",
		"iptables-legacy-save", "ip6tables-legacy-save"},
		DenyFlags: []string{"-M", "--modprobe*"}, DenyUnlessSandbox: []string{"-f", "--file*"}},
	Rule{Names: []string{"nft"}, Sub: []string{"list", "describe"}, ValFlags: []string{"-I", "--includepath"},
		DenyFlags: []string{"-f", "--file*", "-i", "--interactive"}, Check: checkNetNft},
	Rule{Names: []string{"ufw"}, Sub: []string{"status", "show", "version", "app list", "app info"}},
	Rule{Names: []string{"firewall-cmd"}, Check: checkNetFirewalld},

	// curl is allowed with any method and URL; only local file access is
	// restricted (see checks_network_curl.go).
	Rule{Names: []string{"curl"}, Check: checkNetCurl,
		DenyFlags: []string{"--upload-file", "--config", "--unix-socket", "--abstract-unix-socket",
			"--variable", "--expand*"},
		DenyUnlessSandbox: []string{"--create-dirs", "--libcurl", "--etag-save", "--hsts", "--alt-svc",
			"--remote-name*", "--ssl-sessions"}},
	Rule{Names: []string{"wget"}, Check: checkNetWget,
		DenyFlags: []string{"-e", "--execute*", "--config*", "-i", "--input-file*", "--post-file*",
			"--body-file*", "--use-askpass*", "-b", "--background*"},
		DenyUnlessSandbox: []string{"-o", "--output-file*", "-a", "--append-output*", "--save-cookies*",
			"--warc-file*", "--rejected-log*", "-P", "--directory-prefix*"}},
	Rule{Names: []string{"nc", "ncat", "netcat"}, Require: []string{"-z"},
		DenyFlags:         []string{"-e", "-c", "-l", "--exec*", "--sh-exec*", "--lua-exec*", "--listen", "--keep-open"},
		DenyUnlessSandbox: []string{"-o", "--output*", "--hex-dump*"}},
)
