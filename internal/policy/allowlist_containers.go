package policy

// kubeValFlags consume the next argument; they may precede the subcommand
// (kubectl -n NS get ...).
var kubeValFlags = []string{"-n", "--namespace", "--context", "--kubeconfig", "-l", "--selector",
	"-o", "--output", "-c", "--container", "--cluster", "--user", "-s", "--server", "--token",
	"--as", "--as-group", "--request-timeout", "--field-selector", "--sort-by", "-L",
	"--label-columns", "--tail", "--since", "--timeout", "--max-log-requests", "--limit", "--since-time", "--limit-bytes", "--chunk-size",
	"--template", "--cache-dir", "--certificate-authority", "--client-certificate", "--client-key"}

// unboundedKube: -f/-w as prefixes, because the cluster matcher would flag
// "-owide" for -w. kubectl has no other options starting with -f or -w.
var unboundedKube = []string{"-f*", "--follow*", "-w*", "--watch*"}

// ctrAliases expands "group sub" Sub entries for every group alias.
func ctrAliases(groups []string, subs ...string) []string {
	var out []string
	for _, g := range groups {
		for _, s := range subs {
			out = append(out, g+" "+s)
		}
	}
	return out
}

func ctrConcat(parts ...[]string) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// containersRules is the "containers" category: docker/podman, kubectl,
// crictl, ctr and helm. Only inspection subcommands are allowed; everything
// that creates, runs, stops or removes is denied by omission.
var containersRules = category("containers",
	Rule{Names: []string{"docker", "podman"}, DynOK: true, DenyUnbounded: []string{"--follow*"}, Check: checkDocker},
	Rule{Names: []string{"docker-compose", "podman-compose"}, DynOK: true, DenyUnbounded: []string{"--follow*"},
		Check: checkDockerCompose},
	// Dynamic words are vetted by checkKubeDyn instead of the generic check.
	Rule{Names: []string{"kubectl"}, DynOK: true, Check: checkKubeDyn, ValFlags: kubeValFlags,
		Sub: []string{"get", "describe", "logs", "top", "explain", "version", "api-resources",
			"api-versions", "cluster-info", "events", "config view", "config get-contexts",
			"config current-context", "config get-clusters", "config get-users",
			"auth can-i", "auth whoami"},
		SubCheck: map[string]CheckFunc{
			"get": checkKubeRead, "describe": checkKubeRead,
			"cluster-info": checkKubeClusterInfo, "config view": checkKubeConfigView,
		},
		DenyUnbounded: unboundedKube},
	Rule{Names: []string{"crictl"}, DynOK: true, // only flags can differ; none write
		ValFlags: []string{"-r", "--runtime-endpoint", "-i", "--image-endpoint", "-t", "--timeout", "-c", "--config"},
		Sub: []string{"ps", "pods", "images", "img", "logs", "inspect", "inspecti", "inspectp",
			"inspecte", "stats", "statsp", "info", "version", "imagefsinfo"},
		DenyUnbounded: unboundedKube},
	Rule{Names: []string{"ctr"},
		ValFlags: []string{"-n", "--namespace", "-a", "--address", "--timeout", "--connect-timeout"},
		Sub: ctrConcat(
			ctrAliases([]string{"containers", "container", "c"}, "ls", "list", "info"),
			ctrAliases([]string{"images", "image", "i"}, "ls", "list", "check"),
			ctrAliases([]string{"tasks", "task", "t"}, "ls", "list", "ps"),
			ctrAliases([]string{"namespaces", "namespace", "ns"}, "ls", "list"),
			ctrAliases([]string{"content"}, "ls"), ctrAliases([]string{"leases"}, "ls"),
			[]string{"version"})},
	Rule{Names: []string{"helm"},
		ValFlags: []string{"-n", "--namespace", "--kube-context", "--kubeconfig", "--kube-apiserver",
			"--kube-token", "--kube-as-user", "--kube-as-group", "--registry-config",
			"--repository-config", "--repository-cache", "--version"},
		Sub: ctrConcat([]string{"list", "ls", "status", "history", "version", "env", "repo list",
			"plugin list", "dependency list", "dep list"},
			ctrAliases([]string{"get"}, "all", "hooks", "manifest", "metadata", "notes", "values"),
			ctrAliases([]string{"show"}, "all", "chart", "crds", "readme", "values"),
			ctrAliases([]string{"search"}, "hub", "repo"))},
)
