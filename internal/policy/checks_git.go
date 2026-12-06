package policy

import "strings"

// gitGlobalVal are global options that take a value; gitGlobalBool do not.
var (
	gitGlobalVal  = []string{"-C", "--git-dir", "--work-tree", "--namespace"}
	gitGlobalBool = []string{"--no-pager", "--no-optional-locks", "--no-replace-objects", "--literal-pathspecs",
		"--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs", "--bare", "--no-lazy-fetch", "--version"}
)

// gitPlain are subcommands that only read; they get the common flag denials.
var gitPlain = []string{"status", "log", "diff", "show", "rev-parse", "ls-files", "ls-tree", "blame",
	"describe", "shortlog", "rev-list", "cat-file", "for-each-ref", "show-ref", "count-objects",
	"merge-base", "name-rev", "check-ignore", "var", "version", "diff-tree", "diff-index", "diff-files",
	"whatchanged", "cherry", "range-diff", "show-branch", "ls-remote", "grep", "help", "reflog",
	"branch", "tag", "config", "stash", "worktree", "remote", "notes", "submodule"}

// checkGit validates git: global options, then the subcommand.
//
// Aliases cannot shadow built-in commands, so a name in gitPlain always
// runs the built-in. Global -c / --config-env are denied outright because
// core.pager, core.sshCommand, core.fsmonitor, diff.external or
// alias.x=!cmd can execute programs.
//
// --textconv and --filters are denied: they run programs configured in
// diff.<drv>.textconv / filter.<drv>.clean. Plain "git diff/log -p/show"
// still applies textconv drivers the repository defines; that is a property
// of the repo configuration the operator already trusts, and --no-textconv
// and --no-ext-diff are accepted.
func checkGit(args []string, sandbox bool) error {
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i], "-") && args[i] != "--"; i++ {
		a := args[i]
		name, _, hasEq := strings.Cut(a, "=")
		switch {
		case strings.HasPrefix(a, "-c") || name == "--config-env":
			return vio("deny-flag:-c", "git -c/--config-env sets configuration that can run programs (core.pager, core.sshCommand, aliases)",
				"drop -c; set nothing on the command line")
		case a == "-C" || contains(gitGlobalVal, name) && !hasEq:
			i++
		case contains(gitGlobalVal, name) && hasEq, contains(gitGlobalBool, a):
		default:
			return vio("deny-flag:"+name, "git "+gdShort(name)+" is not allowed in readonly (unknown or executes programs)",
				"use git [-C DIR] [--no-pager] <subcommand>")
		}
	}
	if i >= len(args) {
		return nil // "git --version" or bare "git"
	}
	sub, rest := args[i], args[i+1:]
	if !contains(gitPlain, sub) {
		return vio("sub:"+gdShort(sub), "git "+gdShort(sub)+" is not allowed in readonly (allowed: status, log, diff, show, branch -l, tag -l, remote -v, ...)",
			"use mode standard for state-changing commands")
	}
	if err := gitCommonDeny(sub, rest, sandbox); err != nil {
		return err
	}
	switch sub {
	case "branch":
		return gitBranch(rest)
	case "tag":
		return gitTag(rest)
	case "config":
		return gitConfig(rest)
	case "remote":
		return gitRemote(rest)
	case "stash":
		return gitFirstOf(sub, rest, "list", "show")
	case "worktree":
		return gitFirstOf(sub, rest, "list")
	case "notes":
		return gitFirstOf(sub, rest, "", "list", "show")
	case "submodule":
		return gitFirstOf(sub, rest, "", "status", "summary")
	case "reflog":
		if len(rest) > 0 && (rest[0] == "expire" || rest[0] == "delete") {
			return vio("sub:reflog "+rest[0], "git reflog "+rest[0]+" deletes history", "use git reflog or git reflog show")
		}
	case "grep":
		if hasAny(rest, "-O", "--open-files-in-pager") {
			return vio("deny-flag:-O", "git grep -O runs a pager program on the matches", "drop -O")
		}
	case "ls-remote":
		if hasAny(rest, "--upload-pack", "--exec", "--receive-pack") {
			return vio("deny-flag:--upload-pack", "git ls-remote --upload-pack/--exec runs a program", "drop --upload-pack")
		}
		for _, a := range rest {
			if strings.Contains(a, "::") { // ext::cmd and other remote helpers
				return vio("remote-helper", "git ls-remote with a transport helper URL ("+gdShort(a)+") can run programs", "use an https:// or ssh:// URL")
			}
		}
	case "help":
		if hasAny(rest, "-w", "--web", "-m", "--man", "-i", "--info") {
			return vio("deny-flag:--web", "git help viewers launch a pager or browser", "use git help -a, or git help <cmd> --no-man")
		}
	}
	return nil
}

// gitCommonDeny rejects options that write files or run configured programs.
func gitCommonDeny(sub string, rest []string, sandbox bool) error {
	for _, a := range rest {
		if a == "--" {
			break
		}
		switch {
		case matchFlag(a, "--ext-diff"):
			return vio("deny-flag:--ext-diff", "git "+sub+" --ext-diff runs an external diff program", "use --no-ext-diff")
		case matchFlag(a, "--textconv"):
			return vio("deny-flag:--textconv", "git "+sub+" --textconv runs a configured converter program", "drop --textconv")
		case matchFlag(a, "--filters"):
			return vio("deny-flag:--filters", "git "+sub+" --filters runs configured filter programs", "drop --filters")
		case !sandbox && matchFlag(a, "--output"):
			return vio("deny-flag:--output", "git "+sub+" --output writes a file", "print to stdout, or run in a sandbox")
		}
	}
	return nil
}

func gitFirstOf(sub string, rest []string, ok ...string) error {
	first := ""
	if len(rest) > 0 {
		first = rest[0]
	}
	if contains(ok, first) {
		return nil
	}
	return vio("sub:"+sub+" "+gdShort(first), "git "+sub+" "+gdShort(first)+" is not allowed in readonly (allowed: "+strings.Join(ok, ", ")+")",
		"use git "+sub+" list")
}

var gitListMode = []string{"-l", "--list", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--show-current"}

func gitBranch(rest []string) error {
	spec := gdSpec{
		Short: "alrviq",
		Bool: []string{"--all", "--remotes", "--list", "--verbose", "--show-current", "--ignore-case", "--quiet",
			"--color", "--no-color", "--column", "--no-column", "--abbrev", "--no-abbrev", "--omit-empty"},
		Val: []string{"--sort", "--format", "--points-at"},
		Opt: []string{"--contains", "--no-contains", "--merged", "--no-merged"},
	}
	fl, pos, bad := spec.parse(rest)
	if bad != "" {
		return gdBadFlag("git branch", bad, "use git branch --list [pattern], -a or -r")
	}
	if len(pos) > 0 && !gdHas(fl, gitListMode...) {
		return vio("branch-create", "git branch "+gdShort(pos[0])+" creates a branch", "use git branch --list '"+gdShort(pos[0])+"' to filter")
	}
	return nil
}

func gitTag(rest []string) error {
	spec := gdSpec{
		Short: "li", ShortAtt: "n",
		Bool: []string{"--list", "--ignore-case", "--color", "--no-color", "--column", "--no-column", "--omit-empty"},
		Val:  []string{"--sort", "--format", "--points-at"},
		Opt:  []string{"--contains", "--no-contains", "--merged", "--no-merged"},
	}
	fl, pos, bad := spec.parse(rest)
	if bad != "" {
		return gdBadFlag("git tag", bad, "use git tag -l [pattern]")
	}
	if len(pos) > 0 && !gdHas(fl, "-l", "--list", "-n", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at") {
		return vio("tag-create", "git tag "+gdShort(pos[0])+" creates a tag", "use git tag -l '"+gdShort(pos[0])+"' to filter")
	}
	return nil
}

func gitConfig(rest []string) error {
	spec := gdSpec{
		Short: "lz", ShortVal: "f",
		Bool: []string{"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "--show-origin", "--show-scope",
			"--null", "--includes", "--no-includes", "--global", "--system", "--local", "--worktree", "--name-only",
			"--bool", "--int", "--bool-or-int", "--path", "--expiry-date", "--no-type", "--all", "--regexp", "--fixed-value", "--show-names"},
		Val: []string{"--file", "--blob", "--default", "--type", "--value", "--url"},
	}
	fl, pos, bad := spec.parse(rest)
	if bad != "" {
		return gdBadFlag("git config", bad, "use git config --get KEY or git config --list")
	}
	if len(pos) > 0 && (pos[0] == "get" || pos[0] == "list") || gdHas(fl, "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l") {
		return nil
	}
	return vio("config-write", "git config without --get/--list can write configuration", "use git config --get KEY or git config --list")
}

func gitRemote(rest []string) error {
	_, pos, bad := (gdSpec{Short: "vn", Bool: []string{"--verbose", "--push", "--all"}}).parse(rest)
	if bad != "" {
		return gdBadFlag("git remote", bad, "use git remote -v")
	}
	if len(pos) > 0 && pos[0] != "show" && pos[0] != "get-url" {
		return vio("sub:remote "+gdShort(pos[0]), "git remote "+gdShort(pos[0])+" changes remotes (allowed: -v, show, get-url)", "use git remote -v")
	}
	return nil
}
