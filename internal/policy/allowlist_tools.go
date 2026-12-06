package policy

// toolsRules is the "tools" category: inspection uses of openssl and ssh
// tools, web server config tests, and version/query modes of language
// runtimes. pip, npm and go belong to the packages category. Runtimes only get their version flags;
// anything that runs code is denied.
var toolsRules = category("tools",
	Rule{Names: []string{"openssl"}, Check: checkToolsOpenssl},
	Rule{Names: []string{"ssh-keygen"}, Check: checkToolsSSHKeygen},
	Rule{Names: []string{"sshd"}, Check: checkToolsSshd},
	Rule{Names: []string{"nginx"}, Check: checkToolsNginx},
	Rule{Names: []string{"apachectl", "apache2ctl"}, Check: checkToolsApachectl},
	Rule{Names: []string{"php"}, Check: checkToolsPHP},
	Rule{Names: []string{"node", "nodejs"}, Check: checkToolsNode},
	Rule{Names: []string{"python", "python2", "python3"}, Check: checkToolsPython},
	Rule{Names: []string{"java"}, Check: checkToolsJava},
)
