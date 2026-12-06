package policy

import (
	"sort"
	"strings"
)

// ctrKind says which extra requirement a read-only container subcommand has.
type ctrKind int

const (
	ctrPlain  ctrKind = iota
	ctrLogs           // follow (-f) never ends
	ctrStats          // needs --no-stream
	ctrEvents         // needs --until
	ctrConfig         // compose config: -o writes a file
)

// dockerSubs maps "[group ]subcommand" to its kind. Everything else (run,
// exec, rm, cp, build, pull, prune, ...) is denied by omission.
var dockerSubs = map[string]ctrKind{
	"ps": ctrPlain, "images": ctrPlain, "logs": ctrLogs, "inspect": ctrPlain, "top": ctrPlain,
	"port": ctrPlain, "diff": ctrPlain, "history": ctrPlain, "version": ctrPlain, "info": ctrPlain,
	"stats": ctrStats, "events": ctrEvents,
	"network ls": ctrPlain, "network list": ctrPlain, "network inspect": ctrPlain,
	"volume ls": ctrPlain, "volume list": ctrPlain, "volume inspect": ctrPlain,
	"image ls": ctrPlain, "image list": ctrPlain, "image inspect": ctrPlain, "image history": ctrPlain,
	"container ls": ctrPlain, "container list": ctrPlain, "container ps": ctrPlain,
	"container inspect": ctrPlain, "container logs": ctrLogs, "container top": ctrPlain,
	"container port": ctrPlain, "container diff": ctrPlain, "container stats": ctrStats,
	"system df": ctrPlain, "system info": ctrPlain, "system events": ctrEvents,
}

var composeSubs = map[string]ctrKind{
	"ps": ctrPlain, "ls": ctrPlain, "logs": ctrLogs, "config": ctrConfig,
	"images": ctrPlain, "top": ctrPlain, "version": ctrPlain,
}

// Global options that take a value (docker, podman, compose).
var dockerGlobalVal = []string{"-H", "--host", "--context", "-c", "--config", "-l", "--log-level",
	"--connection", "--url", "--identity", "--tlscacert", "--tlscert", "--tlskey", "--root", "--runroot"}

var composeGlobalVal = []string{"-f", "--file", "-p", "--project-name", "--project-directory",
	"--profile", "--env-file", "--ansi", "--parallel", "--progress",
	"-H", "--host", "--context", "-c", "--log-level"}

// ctrKeys returns "compose ps"-style sub names with a prefix, sorted.
func ctrKeys(m map[string]ctrKind, prefix string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, prefix+k)
	}
	sort.Strings(out)
	return out
}

// ctrSkipGlobal returns the index of the first non-option argument,
// stepping over the values of valFlags. Other options count as booleans.
func ctrSkipGlobal(args, valFlags []string) int {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") && args[i] != "--" {
		if contains(valFlags, args[i]) {
			i++
		}
		i++
	}
	return i
}

// ctrShortHas reports whether short flag ch occurs in a short option
// cluster. valLetters are short flags that take a value; the rest of that
// argument (or the next argument) is the value, not more flags.
func ctrShortHas(args []string, ch byte, valLetters string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return false
		}
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		for j := 1; j < len(a); j++ {
			c := a[j]
			if c == ch {
				return true
			}
			if strings.IndexByte(valLetters, c) >= 0 {
				if j == len(a)-1 {
					i++
				}
				break
			}
		}
	}
	return false
}

// ctrFlagOn reports whether the long flag is present and not set to false.
func ctrFlagOn(args []string, name string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == name {
			return true
		}
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v != "false" && v != "0"
		}
	}
	return false
}

func ctrHasValue(args []string, name string) bool {
	for _, a := range args {
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

func ctrNoFollow(cmd string) error {
	// Check functions do not see the timeout wrapper, so -f is always denied;
	// the long form --follow is handled by Rule.DenyUnbounded and may be
	// used under timeout.
	return vio("deny-flag:-f", cmd+" -f follows output forever and is not allowed in readonly",
		"use --tail N, or timeout N "+cmd+" --follow")
}

// ctrKindCheck applies the per-kind requirement.
func ctrKindCheck(cmd string, kind ctrKind, rest []string, sandbox bool) error {
	switch kind {
	case ctrLogs:
		if ctrShortHas(rest, 'f', "n") {
			return ctrNoFollow(cmd)
		}
	case ctrStats:
		if !ctrFlagOn(rest, "--no-stream") {
			return vio("require:--no-stream", cmd+" streams forever without --no-stream", "add --no-stream")
		}
	case ctrEvents:
		if !ctrHasValue(rest, "--until") {
			return vio("require:--until", cmd+" streams forever without --until", "add --since/--until, e.g. --until 0s")
		}
	case ctrConfig:
		if !sandbox {
			if ctrShortHas(rest, 'o', "") || hasFlag(rest, "--output") {
				return vio("deny-flag:--output", cmd+" -o/--output writes a file", "print to stdout instead")
			}
			for _, a := range rest {
				if hasDyn(a) {
					return vio("dynamic-arg", cmd+": dynamic argument cannot be verified in readonly", "use a literal argument")
				}
			}
		}
	}
	return nil
}

// checkDocker validates docker/podman: global options, then the command
// word (optionally "group sub"), then per-kind requirements.
func checkDocker(args []string, sandbox bool) error {
	i := ctrSkipGlobal(args, dockerGlobalVal)
	if i >= len(args) {
		return nil
	}
	word, rest := args[i], args[i+1:]
	if word == "compose" {
		return checkCompose("docker compose", rest, sandbox)
	}
	key := word
	switch word {
	case "network", "volume", "image", "container", "system":
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return vio("sub-required", "docker "+word+" needs a read-only subcommand", "use e.g. docker "+word+" ls")
		}
		key, rest = word+" "+rest[0], rest[1:]
	}
	kind, ok := dockerSubs[key]
	if !ok {
		return vio("sub:"+word, "docker "+gdShort(key)+" is not allowed in readonly (allowed: ps, images, logs, inspect, top, stats --no-stream, ...)",
			"use mode standard for state-changing commands")
	}
	return ctrKindCheck("docker "+key, kind, rest, sandbox)
}

func checkDockerCompose(args []string, sandbox bool) error {
	return checkCompose("docker-compose", args, sandbox)
}

// checkCompose handles everything after "compose" (flags such as -f FILE,
// -p NAME precede the subcommand).
func checkCompose(cmd string, args []string, sandbox bool) error {
	i := ctrSkipGlobal(args, composeGlobalVal)
	if i >= len(args) {
		return vio("sub-required", cmd+" needs a read-only subcommand (ps, ls, logs, config, images, top, version)", "add one of the allowed subcommands")
	}
	kind, ok := composeSubs[args[i]]
	if !ok {
		return vio("sub:"+args[i], cmd+" "+gdShort(args[i])+" is not allowed in readonly (allowed: ps, ls, logs, config, images, top, version)",
			"use mode standard for state-changing commands")
	}
	return ctrKindCheck(cmd+" "+args[i], kind, args[i+1:], sandbox)
}
