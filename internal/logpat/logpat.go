package logpat

import "strings"

// Summarize parses raw text and groups it: the one-call entry point.
func Summarize(text string, po Options, gro GroupOptions) (Result, []Record) {
	recs := ParseLines(strings.Split(text, "\n"), po)
	return Group(recs, gro), recs
}
