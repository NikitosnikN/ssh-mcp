package policy

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// dlRedirectRisk reports why writing to p is risky ("" when it is fine).
// truncate is true for operators that empty the file first (>, >|, &>).
func dlRedirectRisk(p string, truncate bool) string {
	if !strings.HasPrefix(p, "/") || hasDyn(p) {
		return ""
	}
	c := path.Clean(p)
	if c == "/proc/sysrq-trigger" {
		return "triggers a kernel SysRq action"
	}
	if strings.HasPrefix(c, "/dev/") && !dlSafeDev(c) {
		return "writes directly to a device"
	}
	if !truncate {
		return ""
	}
	for _, d := range []string{"/etc/", "/boot/", "/usr/"} {
		if strings.HasPrefix(c, d) {
			return "truncates a system file"
		}
	}
	return ""
}

// redirects judges the output redirects of a statement.
func (w *denyWalker) redirects(s *syntax.Stmt) {
	for _, r := range s.Redirs {
		if r.Word == nil {
			continue
		}
		var truncate bool
		switch r.Op {
		case syntax.RdrOut, syntax.RdrClob, syntax.RdrAll:
			truncate = true
		case syntax.AppOut, syntax.AppAll:
		default:
			continue
		}
		target, _ := wordString(r.Word)
		if why := dlRedirectRisk(target, truncate); why != "" {
			w.denyAs("redirect", "redirect", "redirect "+r.Op.String()+" "+shorten(target)+" "+why,
				"use tee -a or a targeted edit, or confirm")
			return
		}
	}
}
