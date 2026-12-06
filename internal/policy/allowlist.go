package policy

// registry lists every builtin category. To add a category, create
// allowlist_<name>.go with
//
//	var <name>Rules = category("<name>", Rule{Names: ...}, ...)
//
// and append it here. The first rule that names a command wins.
func registry() [][]Rule {
	return [][]Rule{
		filesRules,
		shellRules,
		systemRules,
		servicesRules,
		networkRules,
		containersRules,
		packagesRules,
		disksRules,
		gitRules,
		toolsRules,
	}
}
