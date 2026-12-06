package policy

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// walker checks a parsed command in readonly mode. It stops at the first
// violation (w.v).
type walker struct {
	c       *Checker
	sandbox bool
	bounded bool // inside timeout: unbounded flags (tail -f) are fine
	v       *violation
	ins     []insertion
	depth   int
}

const maxDepth = 64

func (w *walker) fail(cmd, rule, reason, suggestion string) {
	if w.v == nil {
		w.v = &violation{Rule: rule, Reason: reason, Suggestion: suggestion, Cmd: cmd}
	}
}

func (w *walker) stmts(l []*syntax.Stmt) {
	for _, s := range l {
		if w.v != nil {
			return
		}
		w.stmt(s)
	}
}

func (w *walker) stmt(s *syntax.Stmt) {
	if s == nil || w.v != nil {
		return
	}
	if w.depth++; w.depth > maxDepth {
		w.fail("", "nesting", "command is nested too deeply", "simplify the command")
		return
	}
	defer func() { w.depth-- }()
	if s.Background || s.Coprocess || s.Disown {
		w.fail("&", "background", "background execution (&) is not allowed in readonly", "use the background job option of run")
		return
	}
	for _, r := range s.Redirs {
		w.redirect(r)
	}
	if s.Cmd != nil && w.v == nil {
		w.command(s.Cmd)
	}
}

func (w *walker) redirect(r *syntax.Redirect) {
	if r.Word != nil {
		w.word(r.Word)
	}
	if r.Hdoc != nil {
		w.word(r.Hdoc)
	}
	if w.v != nil || r.Word == nil {
		return
	}
	target, static := wordString(r.Word)
	switch r.Op {
	case syntax.RdrIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		return
	case syntax.DplIn, syntax.DplOut:
		if static && (target == "-" || isDigits(strings.TrimSuffix(target, "-"))) {
			return // fd duplication, 2>&1
		}
	}
	if w.sandbox {
		return
	}
	switch target {
	case "/dev/null", "/dev/stdout", "/dev/stderr":
		return
	}
	w.fail("", "redirect", "redirecting output to a file ("+r.Op.String()+" "+shorten(target)+") is not allowed in readonly",
		"drop the redirect or use mode standard")
}

func shorten(s string) string {
	s = strings.ReplaceAll(s, dynMark, "$?")
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// word recurses into command and process substitutions inside a word and
// refuses assignments hidden in expansions.
func (w *walker) word(wd *syntax.Word) {
	if wd == nil {
		return
	}
	syntax.Walk(wd, func(n syntax.Node) bool {
		if w.v != nil {
			return false
		}
		switch x := n.(type) {
		case *syntax.CmdSubst:
			w.stmts(x.Stmts)
			return false
		case *syntax.ProcSubst:
			w.stmts(x.Stmts)
			return false
		case *syntax.ParamExp:
			if x.Exp != nil && x.Param != nil && dangerousAssign(x.Param.Value, "") &&
				(x.Exp.Op == syntax.AssignUnset || x.Exp.Op == syntax.AssignUnsetOrNull) {
				w.fail("", "assign:"+x.Param.Value, "assigning "+x.Param.Value+" is not allowed in readonly", "use mode standard")
			}
		case *syntax.BinaryArithm:
			if isAssignOp(x.Op.String()) {
				w.fail("", "arith-assign", "assignments inside arithmetic expansion are not allowed in readonly", "use mode standard")
			}
		case *syntax.UnaryArithm:
			if s := x.Op.String(); s == "++" || s == "--" {
				w.fail("", "arith-assign", "assignments inside arithmetic expansion are not allowed in readonly", "use mode standard")
			}
		}
		return true
	})
}

func isAssignOp(op string) bool {
	switch op {
	case "==", "!=", "<=", ">=", "<", ">":
		return false
	}
	return strings.HasSuffix(op, "=")
}

func (w *walker) assign(a *syntax.Assign) {
	if a.Name != nil && dangerousAssign(a.Name.Value, "") {
		v := ""
		if a.Value != nil {
			v, _ = wordString(a.Value)
		}
		if dangerousAssign(a.Name.Value, v) {
			w.fail("", "assign:"+a.Name.Value, "assigning "+a.Name.Value+" is not allowed in readonly (changes how commands run)", "use mode standard")
			return
		}
	}
	w.word(a.Value)
	if a.Array != nil {
		for _, e := range a.Array.Elems {
			w.word(e.Value)
		}
	}
}

func (w *walker) command(cmd syntax.Command) {
	switch x := cmd.(type) {
	case *syntax.CallExpr:
		w.call(x)
	case *syntax.Subshell:
		w.stmts(x.Stmts)
	case *syntax.Block:
		w.stmts(x.Stmts)
	case *syntax.BinaryCmd:
		w.stmt(x.X)
		w.stmt(x.Y)
	case *syntax.IfClause:
		for c := x; c != nil && w.v == nil; c = c.Else {
			w.stmts(c.Cond)
			w.stmts(c.Then)
		}
	case *syntax.WhileClause:
		w.stmts(x.Cond)
		w.stmts(x.Do)
	case *syntax.ForClause:
		w.forClause(x)
	case *syntax.CaseClause:
		w.word(x.Word)
		for _, it := range x.Items {
			for _, p := range it.Patterns {
				w.word(p)
			}
			w.stmts(it.Stmts)
		}
	case *syntax.TimeClause:
		w.stmt(x.Stmt)
	case *syntax.TestClause:
		w.test(x.X)
	case *syntax.DeclClause:
		w.decl(x)
	case *syntax.FuncDecl:
		w.fail("function", "funcdecl", "function definitions are not allowed in readonly", "inline the commands")
	case *syntax.CoprocClause:
		w.fail("coproc", "coproc", "coproc is not allowed in readonly", "use mode standard")
	case *syntax.ArithmCmd, *syntax.LetClause:
		w.fail("((", "arith-cmd", "arithmetic commands are not allowed in readonly", "use $(( )) inside echo, or mode standard")
	default:
		w.fail("", "unsupported", "unsupported shell construct in readonly", "use a simpler command")
	}
}

func (w *walker) forClause(x *syntax.ForClause) {
	switch l := x.Loop.(type) {
	case *syntax.WordIter:
		if dangerousAssign(l.Name.Value, "") {
			w.fail("for", "assign:"+l.Name.Value, "loop variable "+l.Name.Value+" is not allowed in readonly", "rename the variable")
			return
		}
		for _, it := range l.Items {
			w.word(it)
		}
	default:
		w.fail("for", "cstyle-for", "C-style for loops are not allowed in readonly", "use for x in ...")
		return
	}
	w.stmts(x.Do)
}

func (w *walker) test(e syntax.TestExpr) {
	switch t := e.(type) {
	case *syntax.BinaryTest:
		w.test(t.X)
		w.test(t.Y)
	case *syntax.UnaryTest:
		w.test(t.X)
	case *syntax.ParenTest:
		w.test(t.X)
	case *syntax.Word:
		w.word(t)
	}
}

func (w *walker) decl(x *syntax.DeclClause) {
	if x.Variant == nil || x.Variant.Value != "export" {
		name := "declare"
		if x.Variant != nil {
			name = x.Variant.Value
		}
		w.fail(name, "decl", name+" is not allowed in readonly", "use export or mode standard")
		return
	}
	for _, a := range x.Assigns {
		w.assign(a)
	}
	for _, a := range x.Args {
		if a.Name == nil { // naked word: export -f, -n ...
			w.fail("export", "export-flag", "export options are not allowed in readonly", "use export NAME=value")
			return
		}
		w.assign(a)
	}
}
