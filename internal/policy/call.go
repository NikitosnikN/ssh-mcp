package policy

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// carg is one word of a simple command.
type carg struct {
	s      string       // value; run-time parts are dynMark
	static bool         // no run-time parts
	w      *syntax.Word // source word (for rewrite offsets)
}

func cargStrings(a []carg) []string {
	out := make([]string, len(a))
	for i, x := range a {
		out[i] = x.s
	}
	return out
}

func (w *walker) call(x *syntax.CallExpr) {
	for _, a := range x.Assigns {
		w.assign(a)
		if w.v != nil {
			return
		}
	}
	if len(x.Args) == 0 {
		return
	}
	args := make([]carg, len(x.Args))
	for i, wd := range x.Args {
		w.word(wd)
		s, st := wordString(wd)
		args[i] = carg{s: s, static: st, w: wd}
	}
	if w.v != nil {
		return
	}
	w.invoke(args)
}

// invoke checks a command given as words, unwrapping wrappers recursively.
func (w *walker) invoke(args []carg) {
	if w.v != nil {
		return
	}
	if w.depth++; w.depth > maxDepth {
		w.fail("", "nesting", "command is nested too deeply", "simplify the command")
		return
	}
	defer func() { w.depth-- }()
	if len(args) == 0 {
		return
	}
	head := args[0]
	if !head.static || head.s == "" {
		w.fail(shorten(head.s), "dynamic-command", "the command name is built at run time and cannot be verified", "write the command name literally")
		return
	}
	name := head.s
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		switch name[:i] {
		case "/usr/bin", "/bin", "/usr/sbin", "/sbin":
			name = name[i+1:]
		default:
			w.fail(name, "path-command", "commands given by path are only allowed from /usr/bin, /bin, /usr/sbin, /sbin", "use the plain command name")
			return
		}
	}
	rest := args[1:]
	switch name {
	case "eval", "exec", "source", ".", "trap", "alias", "unalias", "coproc", "function", "enable", "builtin":
		w.fail(name, "builtin", name+" executes arbitrary code and is not allowed in readonly", "run the command directly")
	case "nohup", "watch", "setsid", "disown", "bg", "fg", "at", "batch", "screen", "tmux", "script":
		w.fail(name, "background", name+" runs commands detached or unbounded; not allowed in readonly", "use the background job option of run")
	case "sudo":
		w.sudo(head, rest)
	case "env":
		w.env(rest)
	case "timeout":
		w.timeout(rest)
	case "nice":
		w.wrapFlags(rest, "n")
	case "ionice":
		w.ionice(rest)
	case "stdbuf":
		w.wrapFlags(rest, "ioe")
	case "xargs":
		w.xargs(rest)
	case "command":
		w.command2(rest)
	default:
		w.rule(name, rest)
	}
}

func (w *walker) rule(name string, rest []carg) {
	r := w.c.extra[name]
	if r == nil {
		r = w.c.rules[name]
	}
	if r == nil {
		w.fail(name, "not-allowlisted", name+" is not in the readonly allowlist", "use mode standard, or ask the operator to add it to policy.extra_allow")
		return
	}
	if v := r.apply(name, cargStrings(rest), w.sandbox, w.bounded); v != nil {
		v.Cmd = name
		w.v = v
	}
}

// sudo: only non-interactive, no shells/editors/user switching; the inner
// command is checked like any other. -n is added when missing.
func (w *walker) sudo(head carg, rest []carg) {
	hasN := false
	i := 0
loop:
	for ; i < len(rest); i++ {
		a := rest[i].s
		switch {
		case a == "--":
			i++
			break loop
		case a == "-n" || a == "--non-interactive":
			hasN = true
		case a == "-E" || a == "-H" || a == "--preserve-env" || a == "-k" || a == "--reset-timestamp":
		case !strings.HasPrefix(a, "-"):
			break loop
		default:
			w.fail("sudo", "sudo-flag", "sudo "+shorten(a)+" is not allowed in readonly (only -n, -E, -H)", "use sudo -n <command>")
			return
		}
	}
	if i >= len(rest) {
		w.fail("sudo", "sudo-bare", "sudo needs a command to run", "use sudo -n <command>")
		return
	}
	if !hasN && head.w != nil {
		w.ins = append(w.ins, insertion{off: int(head.w.End().Offset()), text: " -n"})
	}
	if _, _, ok := assignName(rest[i].s); ok {
		w.fail("sudo", "sudo-env", "sudo VAR=value is not allowed in readonly", "drop the assignment")
		return
	}
	switch strings.TrimPrefix(rest[i].s, "/usr/bin/") {
	case "su", "sudoedit", "visudo", "sudo":
		w.fail("sudo", "sudo-shell", "sudo "+rest[i].s+" is not allowed in readonly", "use sudo -n <read-only command>")
		return
	}
	w.invoke(rest[i:])
}

func (w *walker) env(rest []carg) {
	i := 0
	for ; i < len(rest); i++ {
		a := rest[i].s
		switch {
		case a == "--":
			i++
			goto done
		case a == "-i" || a == "-" || a == "--ignore-environment" || a == "-0" || a == "--null":
		case a == "-u" || a == "--unset":
			i++
		case strings.HasPrefix(a, "--unset="):
		case strings.HasPrefix(a, "-"):
			w.fail("env", "env-flag", "env "+shorten(a)+" is not allowed in readonly", "use env VAR=value command")
			return
		default:
			if n, v, ok := assignName(a); ok {
				if dangerousAssign(n, v) || hasDyn(n) {
					w.fail("env", "assign:"+n, "setting "+n+" is not allowed in readonly (changes how commands run)", "drop the assignment")
					return
				}
				continue
			}
			goto done
		}
	}
done:
	if i < len(rest) {
		w.invoke(rest[i:])
	}
}

func (w *walker) timeout(rest []carg) {
	i := 0
	for ; i < len(rest); i++ {
		a := rest[i].s
		if a == "--" {
			i++
			break
		}
		if a == "-k" || a == "-s" || a == "--kill-after" || a == "--signal" {
			i++
			continue
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
	}
	if i >= len(rest) || !rest[i].static || !isDuration(rest[i].s) || i+1 >= len(rest) {
		w.fail("timeout", "timeout-form", "timeout needs a literal duration and a command", "use timeout 30 <command>")
		return
	}
	old := w.bounded
	w.bounded = true
	w.invoke(rest[i+1:])
	w.bounded = old
}

func isDuration(s string) bool {
	if s != "" && strings.ContainsRune("smhd", rune(s[len(s)-1])) {
		s = s[:len(s)-1]
	}
	return isNumber(s)
}

// wrapFlags unwraps nice/stdbuf style wrappers: the two-character options
// listed in valShort take the next word as value; the first non-option word
// starts the command.
func (w *walker) wrapFlags(rest []carg, valShort string) {
	i := 0
	for ; i < len(rest); i++ {
		a := rest[i].s
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
		if len(a) == 2 && strings.Contains(valShort, a[1:]) {
			i++
		}
	}
	if i < len(rest) {
		w.invoke(rest[i:])
	}
}

func (w *walker) ionice(rest []carg) {
	i := 0
	for ; i < len(rest); i++ {
		a := rest[i].s
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
		if a == "-p" || a == "-P" || a == "-u" || strings.HasPrefix(a, "--pid") {
			w.fail("ionice", "ionice-pid", "ionice on existing processes is not allowed in readonly", "wrap a command instead")
			return
		}
		if a == "-c" || a == "-n" || a == "--class" || a == "--classdata" {
			i++
		}
	}
	if i < len(rest) {
		w.invoke(rest[i:])
	}
}

// command allows `command -v name` and `command [-p] cmd args`.
func (w *walker) command2(rest []carg) {
	i := 0
	for ; i < len(rest) && (rest[i].s == "-p" || rest[i].s == "--"); i++ {
	}
	if i < len(rest) && (rest[i].s == "-v" || rest[i].s == "-V") {
		return
	}
	if i < len(rest) {
		w.invoke(rest[i:])
	}
}
