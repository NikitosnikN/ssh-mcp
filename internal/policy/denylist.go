package policy

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Standard-mode denylist (docs/design.md §6.5). Destructive commands are not
// denied but need confirmation: the verdict is Confirm. The walker looks at
// every simple command of the AST (pipelines, lists, subshells, command
// substitutions, bash -c strings, wrappers such as sudo/env/xargs) and at
// output redirects. The first hit wins.

// dlMaxNest bounds re-parsing of bash -c / eval strings.
const dlMaxNest = 8

type denyWalker struct {
	hit  *violation
	nest int
	cur  string // name of the command being judged
}

// denylistCheck returns a Confirm decision for the first destructive
// command found in f.
func denylistCheck(f *syntax.File) (Decision, bool) {
	w := &denyWalker{}
	w.file(f)
	if w.hit == nil {
		return Decision{}, false
	}
	h := w.hit
	return Decision{Verdict: Confirm, Cmd: h.Cmd, Rule: h.Rule, Reason: h.Reason, Suggestion: h.Suggestion}, true
}

// deny records a hit for the current command.
func (w *denyWalker) deny(rule, reason, suggestion string) {
	w.denyAs(w.cur, rule, reason, suggestion)
}

func (w *denyWalker) denyAs(cmd, rule, reason, suggestion string) {
	if w.hit == nil {
		w.hit = &violation{Cmd: cmd, Rule: "standard:" + cmd + ":" + rule, Reason: reason, Suggestion: suggestion}
	}
}

func (w *denyWalker) file(f *syntax.File) {
	if w.nest++; w.nest > dlMaxNest {
		return
	}
	defer func() { w.nest-- }()
	syntax.Walk(f, func(n syntax.Node) bool {
		if w.hit != nil {
			return false
		}
		switch x := n.(type) {
		case *syntax.Stmt:
			w.redirects(x)
		case *syntax.CallExpr:
			w.call(x)
		}
		return w.hit == nil
	})
}

func (w *denyWalker) call(x *syntax.CallExpr) {
	if len(x.Args) == 0 {
		return
	}
	args := make([]carg, len(x.Args))
	for i, wd := range x.Args {
		s, st := wordString(wd)
		args[i] = carg{s: s, static: st, w: wd}
	}
	w.invoke(args)
}

// invoke judges a command given as words, peeling off wrappers.
func (w *denyWalker) invoke(args []carg) {
	for len(args) > 0 && w.hit == nil {
		head := args[0]
		if !head.static || head.s == "" {
			return
		}
		name := head.s
		if i := strings.LastIndexByte(name, '/'); i >= 0 {
			name = name[i+1:]
		}
		rest := args[1:]
		if inner, ok := w.unwrap(name, rest); ok {
			args = inner
			continue
		}
		if script, ok := dlShellScript(name, rest); ok {
			w.script(script)
			return
		}
		if fn := dlRuleFor(name); fn != nil {
			w.cur = name
			fn(w, dlArgStrings(rest))
		}
		return
	}
}

// script judges a shell string (bash -c '...', eval ...).
func (w *denyWalker) script(src string) {
	f, err := parse(src)
	if err != nil {
		return
	}
	w.file(f)
}

// unwrap returns the command a wrapper runs.
func (w *denyWalker) unwrap(name string, rest []carg) ([]carg, bool) {
	switch name {
	case "sudo", "doas":
		return dlSkipAssigns(dlSkip(rest, "-u", "-g", "-h", "-p", "-C", "-r", "-t", "-U", "-D", "-R", "-T",
			"--user", "--group", "--host", "--prompt", "--chdir")), true
	case "env":
		return dlSkipAssigns(dlSkip(rest, "-u", "-C", "--unset", "--chdir")), true
	case "timeout":
		r := dlSkip(rest, "-k", "-s", "--kill-after", "--signal")
		if len(r) > 0 {
			r = r[1:] // duration
		}
		return r, true
	case "nice":
		return dlSkip(rest, "-n", "--adjustment"), true
	case "ionice":
		return dlSkip(rest, "-c", "-n", "-t", "--class", "--classdata"), true
	case "stdbuf":
		return dlSkip(rest, "-i", "-o", "-e", "--input", "--output", "--error"), true
	case "nohup", "setsid", "builtin":
		return dlSkip(rest), true
	case "exec":
		return dlSkip(rest, "-a"), true
	case "watch":
		return dlSkip(rest, "-n", "--interval"), true
	case "time":
		return dlSkip(rest, "-f", "-o", "--format", "--output"), true
	case "command":
		if hasAny(cargStrings(rest), "-v", "-V") {
			return nil, true
		}
		return dlSkip(rest), true
	case "xargs":
		return dlSkip(rest, "-I", "-L", "-n", "-P", "-d", "-E", "-s", "-a",
			"--max-args", "--max-procs", "--delimiter"), true
	}
	return nil, false
}

// dlArgStrings renders words like cargStrings, with a leading $HOME as ~.
func dlArgStrings(a []carg) []string {
	out := make([]string, len(a))
	for i, x := range a {
		out[i] = x.s
		if x.w != nil {
			out[i], _ = dlWordString(x.w)
		}
	}
	return out
}

// dlSkip drops leading options; the options in valued take the next word.
func dlSkip(rest []carg, valued ...string) []carg {
	i := 0
	for i < len(rest) {
		a := rest[i].s
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if contains(valued, a) {
			i++
		}
		i++
	}
	if i > len(rest) {
		i = len(rest)
	}
	return rest[i:]
}

func dlSkipAssigns(rest []carg) []carg {
	for len(rest) > 0 {
		if _, _, ok := assignName(rest[0].s); !ok {
			break
		}
		rest = rest[1:]
	}
	return rest
}

// dlShellScript extracts the literal script of `bash -c`, `su -c` and `eval`.
func dlShellScript(name string, rest []carg) (string, bool) {
	arg := func(i int) (string, bool) {
		if i < len(rest) && rest[i].static {
			return rest[i].s, true
		}
		return "", false
	}
	switch name {
	case "eval":
		parts := make([]string, 0, len(rest))
		for _, r := range rest {
			if !r.static {
				return "", false
			}
			parts = append(parts, r.s)
		}
		return strings.Join(parts, " "), len(parts) > 0
	case "su":
		for i, r := range rest {
			if r.s == "-c" || r.s == "--command" {
				return arg(i + 1)
			}
			if v, ok := strings.CutPrefix(r.s, "--command="); ok {
				return v, r.static
			}
		}
	case "bash", "sh", "zsh", "dash", "ksh", "ash":
		for i := 0; i < len(rest); i++ {
			a := rest[i].s
			switch {
			case a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file":
				i++
			case isCluster(a) && strings.Contains(a, "c"):
				return arg(i + 1)
			case !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+"):
				return "", false
			}
		}
	}
	return "", false
}
