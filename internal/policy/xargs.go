package policy

import "strings"

// xargs: options are skipped (those that read files, open the tty or prompt
// are refused), the remaining words are the command (default echo), which is
// checked as written. Arguments xargs appends from stdin are treated as
// data; this is the same trust level as any piped input.
func (w *walker) xargs(rest []carg) {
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
		switch a {
		case "-a", "--arg-file", "-o", "--open-tty":
			w.fail("xargs", "xargs-file", "xargs "+a+" reads files or the terminal; not allowed in readonly", "pipe the input instead")
			return
		case "-p", "--interactive":
			w.fail("xargs", "xargs-interactive", "xargs -p is interactive", "drop -p")
			return
		case "-I", "-L", "-n", "-P", "-d", "-E", "-s":
			i++ // separate value
		}
	}
	if i < len(rest) {
		w.invoke(rest[i:])
	}
}
