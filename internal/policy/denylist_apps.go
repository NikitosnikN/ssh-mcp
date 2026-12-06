package policy

import "strings"

func dlRegisterApps() {
	dlRules["docker"], dlRules["podman"], dlRules["nerdctl"] = dlDocker, dlDocker, dlDocker
	dlRules["kubectl"], dlRules["oc"] = dlKubectl, dlKubectl
	dlRules["git"] = dlGit
}

// dlDynamic reports an argument that expands at run time to a list of
// things, like $(docker ps -aq) or $IDS.
func dlDynamic(a []string) bool {
	for _, x := range a {
		if hasDyn(x) {
			return true
		}
	}
	return false
}

func dlDocker(w *denyWalker, a []string) {
	sub, rest := dlSub(a, "-H", "--host", "-c", "--context", "--config", "-l", "--log-level", "--connection")
	switch sub {
	case "rm", "kill", "stop", "rmi":
		dlDockerRm(w, sub, rest)
		return
	case "system", "volume", "container", "compose", "swarm":
	default:
		return
	}
	sub2, rest2 := dlSub(rest)
	switch {
	case sub == "system" && sub2 == "prune", sub == "volume" && sub2 == "prune":
		w.deny("prune", w.cur+" "+sub+" prune deletes unused data", "confirm what is pruned")
	case sub == "volume" && (sub2 == "rm" || sub2 == "remove"):
		w.deny("volume-rm", w.cur+" volume rm deletes volume data", "confirm the volumes")
	case sub == "swarm" && sub2 == "leave":
		w.deny("swarm-leave", w.cur+" swarm leave removes the node from the swarm", "confirm")
	case sub == "compose" && sub2 == "down" && hasAny(rest2, "-v", "--volumes"):
		w.deny("compose-down-volumes", w.cur+" compose down -v deletes volumes", "drop -v, or confirm")
	case sub == "container" && (sub2 == "rm" || sub2 == "kill" || sub2 == "stop"):
		dlDockerRm(w, sub2, rest2)
	}
}

// dlDockerRm confirms rm -f / kill / stop / rmi on a dynamic list of ids.
func dlDockerRm(w *denyWalker, sub string, rest []string) {
	force := sub == "kill" || sub == "stop" || hasAny(rest, "-f", "--force")
	if force && dlDynamic(rest) {
		w.deny("bulk", w.cur+" "+sub+" runs on a list built at run time", "list the ids explicitly, or confirm")
	}
}

func dlKubectl(w *denyWalker, a []string) {
	sub, rest := dlSub(a, "-n", "--namespace", "--context", "--cluster", "--kubeconfig", "--user", "-s", "--server",
		"-l", "--selector", "-f", "--filename", "-o", "--output", "-c", "--container")
	switch sub {
	case "drain":
		w.deny("drain", w.cur+" drain evicts all workloads from a node", "confirm the node")
	case "delete":
		if hasAny(rest, "--all", "-A", "--all-namespaces") {
			w.deny("delete-all", w.cur+" delete --all / -A removes every object of a kind", "name the objects, or confirm")
			return
		}
		pos := dlPos(rest, "-n", "--namespace", "--context", "--kubeconfig", "-l", "--selector", "-f", "--filename",
			"-o", "--output", "--grace-period", "--timeout", "--cascade")
		if len(pos) == 0 {
			return
		}
		for _, k := range strings.Split(strings.ToLower(pos[0]), ",") {
			k, _, _ = strings.Cut(k, "/")
			switch k {
			case "namespace", "namespaces", "ns", "pv", "persistentvolume", "persistentvolumes",
				"pvc", "persistentvolumeclaim", "persistentvolumeclaims", "node", "nodes", "no",
				"crd", "customresourcedefinition", "customresourcedefinitions":
				w.deny("delete-"+k, w.cur+" delete "+k+" removes cluster-level or stateful objects", "confirm the target")
				return
			}
		}
	}
}

func dlGit(w *denyWalker, a []string) {
	sub, rest := dlSub(a, "-C", "-c", "--git-dir", "--work-tree", "--namespace")
	switch sub {
	case "push":
		for _, x := range rest {
			if x == "--" {
				break
			}
			if x == "--force" || isCluster(x) && strings.Contains(x[1:], "f") ||
				strings.HasPrefix(x, "+") && len(x) > 1 && !strings.HasPrefix(x, "+-") {
				w.deny("force-push", "git push --force overwrites remote history", "use --force-with-lease, or confirm")
				return
			}
		}
	case "reset":
		if hasFlag(rest, "--hard") {
			w.deny("reset-hard", "git reset --hard discards local changes", "use git stash first, or confirm")
		}
	case "clean":
		if hasAny(rest, "-f", "--force") && !hasAny(rest, "-n", "--dry-run") {
			w.deny("clean", "git clean -f deletes untracked files", "run git clean -n first, or confirm")
		}
	}
}
