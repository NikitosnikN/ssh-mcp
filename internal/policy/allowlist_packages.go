package policy

// pkgAptDeny lists apt-family flags that load arbitrary configuration
// (-o can set Pre-Invoke hooks, -c reads a config file).
var pkgAptDeny = []string{"-o", "-o*", "-c", "-c*", "--option*", "--config-file*"}

// pkgRPMDeny lists rpm operations and macro/exec flags. rpm -q itself is
// enforced by checkRPM.
var pkgRPMDeny = []string{"--install", "--upgrade", "--erase", "--freshen", "--reinstall",
	"--import", "--initdb", "--rebuilddb", "--restore", "--setperms", "--setugids",
	"--addsign", "--resign", "--rebuild", "--recompile", "--define*", "--eval*",
	"--pipe*", "--rcfile*", "--macros*", "-U", "-F", "-e", "-D", "-E"}

// pkgYumSub is the read-only subcommand set shared by dnf and yum.
var pkgYumSub = []string{"list", "info", "repolist", "repoinfo", "check-update", "search",
	"provides", "whatprovides", "repoquery", "deplist", "updateinfo", "check",
	"history list", "history info", "module list", "module info", "group list",
	"group info", "grouplist", "groupinfo", "versionlock list"}

var pkgYumVal = []string{"--enablerepo", "--disablerepo", "--repo", "--repoid", "-x",
	"--exclude", "--releasever", "--installroot", "--arch", "--color", "--errorlevel",
	"--debuglevel", "-d", "-e"}

// packagesRules is the "packages" category: querying package databases.
// Install, remove, upgrade and update subcommands are never allowed.
var packagesRules = category("packages",
	Rule{Names: []string{"dpkg"}, Check: checkDpkg,
		DenyFlags: []string{"-i", "-r", "-P", "-A", "-o", "-o*", "--install", "--unpack",
			"--remove", "--purge", "--configure", "--triggers-only", "--set-selections",
			"--clear-selections", "--add-architecture", "--remove-architecture",
			"--update-avail", "--merge-avail", "--clear-avail", "--forget-old-unavail",
			"--pre-invoke*", "--post-invoke*", "--option*"}},
	plain("dpkg-query"),
	Rule{Names: []string{"apt"}, DenyFlags: pkgAptDeny, ValFlags: []string{"-t", "--target-release", "--default-release"},
		Sub: []string{"list", "show", "search", "policy", "depends", "rdepends", "showsrc"}},
	Rule{Names: []string{"apt-cache"}, DenyFlags: pkgAptDeny, ValFlags: []string{"-t"},
		Sub: []string{"policy", "show", "showpkg", "showsrc", "depends", "rdepends", "search",
			"madison", "stats", "pkgnames", "dumpavail", "unmet", "dump"}},
	Rule{Names: []string{"apt-get"}, DenyFlags: pkgAptDeny, ValFlags: []string{"-t"},
		Sub: []string{"check", "indextargets"}},
	Rule{Names: []string{"apt-mark"}, DenyFlags: append([]string{"-f", "--file*"}, pkgAptDeny...),
		Sub: []string{"showauto", "showmanual", "showhold"}},
	Rule{Names: []string{"rpm"}, DenyFlags: pkgRPMDeny, Check: checkRPM},
	Rule{Names: []string{"dnf", "yum"}, ValFlags: pkgYumVal, Sub: pkgYumSub,
		DenyFlags: []string{"--setopt*", "-c", "--config*"}},
	Rule{Names: []string{"apk"}, ValFlags: []string{"-p", "--root", "-X", "--repository"},
		DenyFlags: []string{"-U", "--update-cache"},
		Sub:       []string{"info", "list", "search", "policy", "version"}},
	Rule{Names: []string{"pacman"}, Check: checkPacman,
		DenyFlags: []string{"-S", "-R", "-U", "-D", "-T", "-F", "--sync", "--remove",
			"--upgrade", "--database", "--files", "--deptest"}},
	Rule{Names: []string{"snap"}, DenyUnbounded: []string{"-f", "--follow"},
		Sub: []string{"list", "info", "services", "find", "version", "changes", "tasks",
			"connections", "interface", "model", "warnings", "logs"}},
	Rule{Names: []string{"flatpak"},
		Sub: []string{"list", "info", "search", "remotes", "remote-ls", "remote-info", "history", "ps"}},
	Rule{Names: []string{"pip", "pip3"}, DenyFlags: []string{"--python"}, DenyUnlessSandbox: []string{"--log"},
		ValFlags: []string{"--proxy", "--retries", "--timeout", "--cert", "--client-cert",
			"--cache-dir", "--trusted-host", "--exists-action", "--use-feature",
			"--use-deprecated", "--log", "--python"},
		Sub: []string{"list", "show", "freeze", "check", "inspect", "config list",
			"cache dir", "cache info", "cache list"}},
	Rule{Names: []string{"npm"}, BareOK: true,
		DenyFlags: []string{"--userconfig*", "--globalconfig*", "--onload-script*"},
		ValFlags: []string{"--prefix", "--registry", "--cache", "--loglevel", "-w", "--workspace",
			"--tag", "--userconfig", "--globalconfig"},
		Sub: []string{"ls", "list", "ll", "la", "view", "info", "show", "outdated", "search",
			"explain", "why", "prefix", "root", "bin"}},
	Rule{Names: []string{"go"}, Sub: []string{"version", "env", "list"}, Check: checkGo},
)
