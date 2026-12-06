package policy

import "strings"

// kubeSecretName reports whether a resource type names secrets:
// secret, secrets, secrets.v1, Secret.
func kubeSecretName(kind string) bool {
	kind = strings.ToLower(kind)
	if i := strings.IndexByte(kind, '.'); i >= 0 {
		kind = kind[:i]
	}
	return kind == "secret" || kind == "secrets"
}

// checkKubeDyn is the generic guard for kubectl. A run-time word could
// expand to --raw, -f or a secrets resource, so it is only accepted where
// it cannot change the meaning: as the value of a value flag or as the name
// part of TYPE/NAME.
func checkKubeDyn(args []string, sandbox bool) error {
	for i, a := range args {
		if a == "--" {
			break
		}
		if !hasDyn(a) {
			continue
		}
		switch {
		case strings.HasPrefix(a, "-"):
			if name, _, _ := strings.Cut(a, "="); hasDyn(name) {
				return vio("dynamic-arg", "kubectl: a flag name built at run time cannot be verified in readonly", "use a literal flag")
			}
		case i > 0 && contains(kubeValFlags, args[i-1]):
		case strings.Contains(a, "/") && !hasDyn(a[:strings.IndexByte(a, '/')]):
		default:
			return vio("dynamic-arg", "kubectl: a run-time argument cannot be verified in readonly (it could be --raw or a secrets resource)",
				"use TYPE/NAME with a literal type, or literal arguments")
		}
	}
	return nil
}

// checkKubeRead guards kubectl get/describe: no secrets, no --raw, no -f/-k
// (a resource read from a file would bypass the secret check).
//
// Every positional is scanned, not only the first, so an unknown value flag
// cannot shift the resource type out of view. `get all` is allowed: the
// "all" category does not include secrets. A pod literally named "secrets"
// is a known false positive.
func checkKubeRead(args []string, sandbox bool) error {
	verb := "get"
	pos := positional(args, kubeValFlags, 1000)
	if len(pos) > 0 {
		verb = pos[0]
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		name, _, _ := strings.Cut(a, "=")
		switch name {
		case "--raw":
			return vio("deny-flag:--raw", "kubectl "+verb+" --raw reads arbitrary API paths (including secrets)", "use kubectl "+verb+" <resource>")
		case "-f", "--filename", "-k", "--kustomize":
			return vio("deny-flag:"+name, "kubectl "+verb+" "+name+" takes the resource from a file and cannot be verified", "name the resource on the command line")
		}
	}
	for _, tok := range pos[min(1, len(pos)):] {
		for _, piece := range strings.Split(tok, ",") {
			kind, _, _ := strings.Cut(piece, "/")
			if kubeSecretName(kind) {
				return vio("secrets", "kubectl "+verb+" secrets is not allowed in readonly (reads credentials)",
					"use kubectl get configmaps, or ask the operator to extend the policy")
			}
		}
	}
	return nil
}

func checkKubeClusterInfo(args []string, sandbox bool) error {
	pos := positional(args, kubeValFlags, 3)
	if len(pos) > 1 {
		return vio("sub:cluster-info "+gdShort(pos[1]), "kubectl cluster-info "+gdShort(pos[1])+" dumps cluster state and may write files",
			"use kubectl cluster-info")
	}
	return nil
}

func checkKubeConfigView(args []string, sandbox bool) error {
	for _, a := range args {
		if name, _, _ := strings.Cut(a, "="); name == "--raw" {
			return vio("deny-flag:--raw", "kubectl config view --raw prints credentials and certificates", "use kubectl config view --minify")
		}
	}
	return nil
}
