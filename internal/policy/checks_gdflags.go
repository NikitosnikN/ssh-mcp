package policy

import "strings"

// gdSpec lists every option a command may be called with ("allowlist the
// flags"). Anything outside the spec is reported as bad, so unknown options
// and abbreviations can never smuggle in a write mode. Shared by the git and
// disks categories.
type gdSpec struct {
	Bool     []string // long flags without a separate value (--x, or --x=attached)
	Val      []string // long flags with a value (--x V or --x=V)
	Opt      []string // long flags whose value is optional; a following non-flag argument is consumed
	Short    string   // short flags without a value, e.g. "lavq"
	ShortVal string   // short flags with a value (attached or next argument)
	ShortAtt string   // short flags with an optional attached value (-n5)
}

type gdFlag struct {
	Name   string // "-l" or "--list" (without "=value")
	Val    string
	HasVal bool
}

// parse splits args into flags and positionals. bad is the first option not
// covered by the spec ("" when everything is covered).
func (s gdSpec) parse(args []string) (flags []gdFlag, pos []string, bad string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return flags, append(pos, args[i+1:]...), ""
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a, "=")
			switch {
			case contains(s.Bool, name):
			case contains(s.Val, name):
				if !hasVal && i+1 < len(args) {
					i++
					val, hasVal = args[i], true
				}
			case contains(s.Opt, name):
				if !hasVal && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
					val, hasVal = args[i], true
				}
			default:
				return flags, pos, a
			}
			flags = append(flags, gdFlag{name, val, hasVal})
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				c := a[j]
				name := "-" + string(c)
				switch {
				case strings.IndexByte(s.Short, c) >= 0:
					flags = append(flags, gdFlag{Name: name})
				case strings.IndexByte(s.ShortVal, c) >= 0:
					val := a[j+1:]
					if val == "" && i+1 < len(args) {
						i++
						val = args[i]
					}
					flags = append(flags, gdFlag{name, val, true})
					j = len(a)
				case strings.IndexByte(s.ShortAtt, c) >= 0:
					flags = append(flags, gdFlag{name, a[j+1:], j+1 < len(a)})
					j = len(a)
				default:
					return flags, pos, name
				}
			}
		default:
			pos = append(pos, a)
		}
	}
	return flags, pos, ""
}

func gdHas(flags []gdFlag, names ...string) bool {
	for _, f := range flags {
		if contains(names, f.Name) {
			return true
		}
	}
	return false
}

// gdBadFlag builds the violation for an option outside the spec.
func gdBadFlag(cmd, bad, hint string) error {
	if strings.HasPrefix(bad, "--") {
		bad, _, _ = strings.Cut(bad, "=")
	}
	return vio("deny-flag:"+bad, cmd+" "+bad+" is not allowed in readonly (may modify state or is unknown)", hint)
}

// gdDevices requires every positional to be an absolute path.
func gdDevices(cmd string, pos []string) error {
	for _, p := range pos {
		if !strings.HasPrefix(p, "/") {
			return vio("operand", cmd+": unexpected argument "+gdShort(p), "pass absolute device paths only")
		}
	}
	return nil
}

func gdShort(s string) string {
	s = strings.ReplaceAll(s, dynMark, "<dynamic>")
	if len(s) > 40 {
		s = s[:40] + "..."
	}
	return s
}
