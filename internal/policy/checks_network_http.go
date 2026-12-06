package policy

import "strings"

// Decision on curl "@file" arguments (-d @f, --data-binary @f, -F x=@f,
// -H @f, --json @f, -w @f): they are DENIED. Reading files is fine in
// readonly, but a CheckFunc cannot run the sensitive-path matcher, and the
// generic word scan sees "@/etc/shadow" as a path starting with "@", so
// the leak would go unnoticed. Alternatives that stay allowed: --data-raw
// (never reads files), or piping the body in with "@-" (stdin).
//
// File-writing options accept /dev/null and "-" (stdout) as targets, so the
// usual health check `curl -s -o /dev/null -w '%{http_code}' URL` works.
// With a sandbox, writes fail at the kernel level and are allowed.

// curlLongOpts are the long options this check cares about. The bool says
// whether the option takes a value.
var curlLongOpts = map[string]bool{
	"--output": true, "--dump-header": true, "--cookie-jar": true, "--stderr": true,
	"--trace": true, "--trace-ascii": true, "--libcurl": true, "--etag-save": true,
	"--hsts": true, "--alt-svc": true, "--ssl-sessions": true,
	"--remote-name": false, "--remote-name-all": false, "--create-dirs": false,
	"--upload-file": true, "--config": true,
	"--data": true, "--data-binary": true, "--data-ascii": true, "--data-urlencode": true,
	"--json": true, "--form": true, "--header": true, "--proxy-header": true,
	"--write-out": true, "--url-query": true,
}

// Options that are exact names of harmless options but prefixes of
// the ones above; never treat them as abbreviations.
var curlHarmless = []string{"--cookie"}

const curlShortValue = "AbcCdeEFHKmoPQrTuUwXxyYzDt" // short options that take a value

var curlShortLong = map[byte]string{
	'o': "--output", 'D': "--dump-header", 'c': "--cookie-jar", 'T': "--upload-file",
	'K': "--config", 'd': "--data", 'F': "--form", 'H': "--header", 'w': "--write-out",
	'O': "--remote-name",
}

// curlResolve maps a (possibly abbreviated) long option to the canonical
// names it may stand for.
func curlResolve(name string) []string {
	if _, ok := curlLongOpts[name]; ok {
		return []string{name}
	}
	if contains(curlHarmless, name) || len(name) < 4 {
		return nil
	}
	var out []string
	for canon := range curlLongOpts {
		if strings.HasPrefix(canon, name) {
			out = append(out, canon)
		}
	}
	return out
}

func netSink(v string) bool {
	switch v {
	case "-", "/dev/null", "/dev/stdout", "/dev/stderr":
		return true
	}
	return false
}

func checkNetCurl(args []string, sandbox bool) error {
	if err := netNoDynFlag(args, sandbox); err != nil {
		return err
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(strings.ToLower(a), "file:") {
			return vio("file-url", "curl file:// URLs read local files without the sensitive-path checks", "use cat for local files")
		}
		if a == "--" {
			break
		}
		var calls [][2]string // canonical option, value
		switch {
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a, "=")
			for _, canon := range curlResolve(name) {
				if curlLongOpts[canon] && !hasVal && i+1 < len(args) {
					val, hasVal = args[i+1], true
				}
				calls = append(calls, [2]string{canon, val})
			}
			if hasVal && !strings.Contains(a, "=") {
				i++
			}
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				c := a[j]
				if long := curlShortLong[c]; long != "" {
					val := ""
					if curlLongOpts[long] {
						if val = a[j+1:]; val == "" && i+1 < len(args) {
							val = args[i+1]
							i++
						}
					}
					calls = append(calls, [2]string{long, val})
				} else if strings.IndexByte(curlShortValue, c) >= 0 {
					if a[j+1:] == "" {
						i++
					}
				}
				if strings.IndexByte(curlShortValue, c) >= 0 {
					break
				}
			}
		}
		for _, c := range calls {
			if err := curlOption(c[0], c[1], sandbox); err != nil {
				return err
			}
		}
	}
	return nil
}

func curlOption(name, val string, sandbox bool) error {
	switch name {
	case "--upload-file", "--config":
		return vio("deny-flag:"+name, "curl "+name+" reads local files into requests or settings and is not allowed in readonly",
			"pass options on the command line; send a body with --data-raw or pipe it with -d @-")
	case "--output", "--dump-header", "--cookie-jar", "--stderr", "--trace", "--trace-ascii",
		"--libcurl", "--etag-save", "--hsts", "--alt-svc", "--ssl-sessions":
		if !sandbox && !netSink(val) {
			return vio("write-file:"+name, "curl "+name+" "+shorten(val)+" writes a local file",
				"write to stdout (-o - or drop it) or /dev/null, or use mode standard")
		}
	case "--remote-name", "--remote-name-all", "--create-dirs":
		if !sandbox {
			return vio("write-file:"+name, "curl "+name+" saves the response to a local file", "drop it and pipe stdout, or use mode standard")
		}
	case "--data", "--data-binary", "--data-ascii", "--json", "--header", "--proxy-header":
		if curlFileRef(val) {
			return curlAtFile(name, val)
		}
	case "--data-urlencode", "--url-query":
		// forms: content, =content, name=content, @file, name@file
		at, eq, dyn := strings.IndexByte(val, '@'), strings.IndexByte(val, '='), strings.Index(val, dynMark)
		if at >= 0 && (eq < 0 || at < eq) && val[at+1:] != "-" || dyn >= 0 && (eq < 0 || dyn < eq) {
			return curlAtFile(name, val)
		}
	case "--form":
		if _, v, ok := strings.Cut(val, "="); ok {
			if curlFileRef(v) || strings.HasPrefix(v, "<") && v != "<-" {
				return curlAtFile(name, val)
			}
		} else if hasDyn(val) {
			return curlAtFile(name, val)
		}
	case "--write-out":
		if curlFileRef(val) {
			return curlAtFile(name, val)
		}
		if !sandbox && strings.Contains(val, "%output{") {
			return vio("write-file:-w", "curl -w %output{} writes a local file", "use a literal format such as -w '%{http_code}'")
		}
	}
	return nil
}

// curlFileRef reports whether a value is "@file" (or can become one at run
// time). "@-" reads stdin and is fine.
func curlFileRef(v string) bool {
	return v != "@-" && (strings.HasPrefix(v, "@") || strings.HasPrefix(v, dynMark))
}

func curlAtFile(name, val string) error {
	return vio("at-file", "curl "+name+" "+shorten(val)+" would read a local file (@file) that cannot be checked against sensitive paths",
		"use --data-raw for literal data, pipe the body with -d @-, or use mode standard")
}

// checkNetWget allows only downloads that go to stdout (-O -, -O /dev/null)
// or --spider. With a sandbox every download target is harmless.
func checkNetWget(args []string, sandbox bool) error {
	if err := netNoDynFlag(args, sandbox); err != nil {
		return err
	}
	const valShort = "OoaetTwQlPiBUIXDARY"
	stdout, spider := false, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			i = len(args)
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a, "=")
			switch {
			case name == "--spider":
				spider = true
			case len(name) >= len("--output-d") && strings.HasPrefix("--output-document", name):
				if !hasVal && i+1 < len(args) {
					i++
					val = args[i]
				}
				stdout = stdout || netSink(val)
				if !sandbox && !netSink(val) {
					return wgetFile(val)
				}
			}
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				c := a[j]
				if c == 'n' { // -nv, -nc ...: the rest of the word belongs to -n
					break
				}
				if strings.IndexByte(valShort, c) < 0 {
					continue
				}
				val := a[j+1:]
				if val == "" && i+1 < len(args) {
					i++
					val = args[i]
				}
				if c == 'O' {
					stdout = stdout || netSink(val)
					if !sandbox && !netSink(val) {
						return wgetFile(val)
					}
				}
				break
			}
		}
	}
	if !sandbox && !stdout && !spider {
		return vio("output-required", "wget saves files; in readonly it needs -O - (or -qO-) or --spider",
			"use wget -qO- URL, or curl -s URL")
	}
	return nil
}

func wgetFile(val string) error {
	return vio("write-file:-O", "wget -O "+shorten(val)+" writes a local file", "use wget -O - (stdout) or -O /dev/null")
}
