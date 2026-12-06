package policy

import (
	"path"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// dlPathOpts tunes dlPathRisk.
type dlPathOpts struct {
	maxDepth int  // absolute paths with at most this many segments are risky
	rel      bool // flag ".", "..", "*" and friends
	dyn      bool // flag run-time paths of depth <= maxDepth
}

// dlHome reports whether p is a plain $HOME / ${HOME} expansion.
func dlHome(p syntax.WordPart) bool {
	pe, ok := p.(*syntax.ParamExp)
	return ok && pe.Param != nil && pe.Param.Value == "HOME" && pe.Exp == nil && pe.Slice == nil &&
		pe.Repl == nil && pe.Index == nil && !pe.Excl && !pe.Length && !pe.Width
}

// dlWordString is wordString that renders a leading $HOME as "~", so home
// directories are judged like literal ones.
func dlWordString(w *syntax.Word) (string, bool) {
	if len(w.Parts) > 0 {
		if dlHome(w.Parts[0]) {
			s, st := wordString(&syntax.Word{Parts: w.Parts[1:]})
			return "~" + s, st
		}
		if dq, ok := w.Parts[0].(*syntax.DblQuoted); ok && len(dq.Parts) > 0 && dlHome(dq.Parts[0]) {
			parts := append([]syntax.WordPart{&syntax.DblQuoted{Parts: dq.Parts[1:]}}, w.Parts[1:]...)
			s, st := wordString(&syntax.Word{Parts: parts})
			return "~" + s, st
		}
	}
	return wordString(w)
}

func dlHasGlob(s string) bool { return strings.ContainsAny(s, "*?[") }

// dlPureWild reports whether a segment is only wildcard characters
// (*, .*, [!.]*): it matches (nearly) everything.
func dlPureWild(s string) bool {
	return dlHasGlob(s) && strings.Trim(s, "*?[]!^.-") == ""
}

// dlNormPath expands ~ and ~user into /home/... so depth can be counted.
func dlNormPath(p string) string {
	switch {
	case p == "~":
		return "/home/~"
	case strings.HasPrefix(p, "~/"):
		return "/home/~" + p[1:]
	case strings.HasPrefix(p, "~"):
		return "/home/" + p[1:] // ~user/...
	}
	return p
}

// dlSegs splits a cleaned path into non-empty segments.
func dlSegs(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// dlScratch reports scratch locations where one level below the root is an
// ordinary place to clean up (/tmp/x).
func dlScratch(segs []string) bool {
	return len(segs) == 2 && !dlHasGlob(segs[1]) && !hasDyn(segs[1]) &&
		(segs[0] == "tmp" || segs[0] == "dev" && segs[1] == "shm")
}

// dlPathRisk judges a path operand of a recursive command and returns what
// makes it risky ("" when it is fine).
func dlPathRisk(p string, o dlPathOpts) string {
	if p == "" {
		return ""
	}
	p = dlNormPath(p)
	switch {
	case strings.HasPrefix(p, dynMark):
		if !o.dyn {
			return ""
		}
		if n := len(dlSegs(p)); n <= o.maxDepth {
			return "a path built at run time"
		}
		return ""
	case strings.HasPrefix(p, "/"):
		return dlAbsRisk(path.Clean(p), o)
	}
	if !o.rel {
		return ""
	}
	return dlRelRisk(path.Clean(p))
}

func dlAbsRisk(p string, o dlPathOpts) string {
	segs := dlSegs(p)
	if len(segs) == 0 {
		return "the root directory"
	}
	for i, s := range segs {
		n := i + 1
		if dlHasGlob(s) && n <= o.maxDepth {
			return "a glob at depth " + strconv.Itoa(n)
		}
	}
	if o.dyn && len(segs) <= o.maxDepth+1 && segs[len(segs)-1] == dynMark {
		return "a path built at run time"
	}
	// ~/* and /home/x/*: the whole home directory.
	if o.maxDepth >= 2 && len(segs) == 3 && (segs[0] == "home" || segs[0] == "root") && dlPureWild(segs[2]) {
		return "the content of a home directory"
	}
	if len(segs) <= o.maxDepth && !dlScratch(segs) {
		return "a top-level path"
	}
	return ""
}

func dlRelRisk(p string) string {
	segs := dlSegs(p)
	k := 0
	for k < len(segs) && segs[k] == ".." {
		k++
	}
	switch {
	case p == ".":
		return "the current directory"
	case k == len(segs) && k > 0:
		return "a parent directory"
	case k < len(segs) && dlPureWild(segs[k]) && (k > 0 || len(segs) == 1):
		return "a wildcard"
	}
	return ""
}
