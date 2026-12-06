package policy

import "strings"

// checkSed refuses scripts that write files or run commands. The script is
// scanned with a small sed lexer; anything it cannot follow is refused.
func checkSed(args []string, sandbox bool) error {
	var scripts []string
	haveE := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if !haveE && i+1 < len(args) {
				scripts = append(scripts, args[i+1])
			}
			return sedScripts(scripts, sandbox)
		case a == "-f" || a == "--file" || strings.HasPrefix(a, "--file=") || strings.HasPrefix(a, "-f"):
			return vio("script-file", "sed -f runs a script from a file that cannot be checked", "pass the script with -e")
		case a == "-e" || a == "--expression":
			haveE = true
			if i+1 < len(args) {
				scripts = append(scripts, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--expression="):
			haveE = true
			scripts = append(scripts, strings.TrimPrefix(a, "--expression="))
		case strings.HasPrefix(a, "-e") && len(a) > 2:
			haveE = true
			scripts = append(scripts, a[2:])
		case a == "-l" || a == "--line-length":
			i++
		case isCluster(a) && strings.HasSuffix(a, "e"):
			haveE = true
			if i+1 < len(args) {
				scripts = append(scripts, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "-") && a != "-":
		default:
			if !haveE && len(scripts) == 0 {
				scripts = append(scripts, a)
			}
		}
	}
	return sedScripts(scripts, sandbox)
}

func sedScripts(scripts []string, sandbox bool) error {
	for _, s := range scripts {
		if err := sedScript(s, sandbox); err != nil {
			return err
		}
	}
	return nil
}

func sedScript(s string, sandbox bool) error {
	if hasDyn(s) {
		return vio("dynamic-script", "sed script is built at run time and cannot be verified", "write the script literally")
	}
	bad := func(what string) error {
		return vio("script-"+what, "sed command "+what+" writes files or runs commands", "use mode standard")
	}
	i, n := 0, len(s)
	for i < n {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == ';' || c == '{' || c == '}' || c == '!':
			i++
		case c == '#':
			for i < n && s[i] != '\n' {
				i++
			}
		case c >= '0' && c <= '9' || c == '$' || c == ',' || c == '+' || c == '~':
			i++
		case c == '/' || c == '\\':
			d := byte('/')
			if c == '\\' {
				if i+1 >= n {
					return vio("script-parse", "unparsable sed script", "simplify the script")
				}
				i++
				d = s[i]
			}
			j := skipDelim(s, i+1, d)
			if j < 0 {
				return vio("script-parse", "unparsable sed script", "simplify the script")
			}
			i = j
			for i < n && (s[i] == 'I' || s[i] == 'M') {
				i++
			}
		default:
			ni, err := sedCommand(s, i, bad)
			if err != nil {
				return err
			}
			i = ni
		}
	}
	return nil
}

// skipDelim returns the index after the closing delimiter d, starting the
// search at i, honouring backslash escapes; -1 when unterminated.
func skipDelim(s string, i int, d byte) int {
	for ; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == d {
			return i + 1
		}
		if s[i] == '[' && d != '[' { // bracket expressions may contain d
			if j := strings.IndexByte(s[i+1:], ']'); j >= 0 && !strings.Contains(s[i:i+1+j], "\n") {
				i += j + 1
			}
		}
	}
	return -1
}

func sedCommand(s string, i int, bad func(string) error) (int, error) {
	n := len(s)
	c := s[i]
	i++
	switch c {
	case 'w', 'W':
		return 0, bad(string(c))
	case 'e':
		return 0, bad("e")
	case 'F', 'z', 'x', 'X', 'g', 'G', 'h', 'H', 'n', 'N', 'p', 'P', 'd', 'D', '=':
		return i, nil
	case 'q', 'Q', 'l', 'L':
		for i < n && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i, nil
	case 's', 'y':
		if i >= n {
			return 0, vio("script-parse", "unparsable sed script", "simplify the script")
		}
		d := s[i]
		j := skipDelim(s, i+1, d)
		if j >= 0 {
			j = skipDelim(s, j, d)
		}
		if j < 0 {
			return 0, vio("script-parse", "unparsable sed script", "simplify the script")
		}
		i = j
		if c == 'y' {
			return i, nil
		}
		for i < n && s[i] != ';' && s[i] != '\n' && s[i] != '}' && s[i] != ' ' && s[i] != '#' {
			if s[i] == 'w' || s[i] == 'e' {
				return 0, bad("s///" + string(s[i]))
			}
			i++
		}
		return i, nil
	case 'r', 'R':
		return 0, bad(string(c))
	case 'b', 't', 'T', ':', 'v':
		for i < n && s[i] != '\n' && s[i] != ';' && s[i] != '}' {
			i++
		}
		return i, nil
	case 'a', 'i', 'c':
		// The text runs to the end of the line (continued after "\\\n").
		for i < n && s[i] != '\n' {
			if s[i] == '\\' && i+1 < n {
				i++
			}
			i++
		}
		return i, nil
	}
	return 0, vio("script-unknown", "unknown sed command "+string(c), "simplify the script")
}
