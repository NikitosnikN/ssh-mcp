package policy

// gitRules is the "git" category. Subcommand and flag rules live in
// checkGit: global -c is denied, branch/tag/config/remote/stash/worktree
// are limited to their listing forms, and options that run configured
// programs (--ext-diff, --textconv) or write files (--output) are denied.
var gitRules = category("git",
	Rule{Names: []string{"git"}, Check: checkGit},
)
