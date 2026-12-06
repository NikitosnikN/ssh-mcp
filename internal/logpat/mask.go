package logpat

import (
	"net/netip"
	"regexp"
	"strings"
)

// Placeholders emitted by Mask.
const (
	PhIP    = "<IP>"
	PhNum   = "<NUM>"
	PhHex   = "<HEX>"
	PhUUID  = "<UUID>"
	PhTS    = "<TS>"
	PhEmail = "<EMAIL>"
	PhDur   = "<DUR>"
	PhMAC   = "<MAC>"
	PhID    = "<ID>"
	PhStr   = "<STR>"
	// PhAny stands for a token that varies between merged templates.
	PhAny = "<*>"
)

// protectMark prefixes a literal that Mask must keep (an HTTP status code):
// digits glued to it are not replaced. Callers remove it with Unprotect.
const protectMark = 1

// Protect marks a literal number so that Mask leaves it alone.
func Protect(s string) string { return string(rune(protectMark)) + s }

// Unprotect removes the marks added by Protect.
func Unprotect(s string) string { return strings.ReplaceAll(s, string(rune(protectMark)), "") }

// longQuoted is the length above which a quoted string is replaced by <STR>.
const longQuoted = 48

var (
	reUUID = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	reTS   = regexp.MustCompile(strings.Join([]string{
		`\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s?(?:Z\b|UTC\b|[+-]\d{2}:?\d{2}\b))?`,
		`\b[A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2}\b`,
		`\b\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?`,
		`\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\b`,
		`\b\d{4}-\d{2}-\d{2}\b`,
	}, "|"))
	reEmail = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`)
	reMAC   = regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b`)
	reIPv4  = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?::\d{1,5})?\b`)
	reIPv6  = regexp.MustCompile(`\[[0-9A-Fa-f:.]+\](?::\d{1,5})?|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*`)
	reHex0x = regexp.MustCompile(`\b0[xX][0-9a-fA-F]+\b`)
	reHexN  = regexp.MustCompile(`\b[0-9a-fA-F]{7,}\b`)
	reDur   = regexp.MustCompile(`\d+(?:\.\d+)?(?:ns|µs|us|ms|min|s|m|h|d)\b`)
	reNum   = regexp.MustCompile(`\d+(?:\.\d+)*`)
	reID    = regexp.MustCompile(`[A-Za-z0-9+/_=-]{24,}`)
	reSpace = regexp.MustCompile(`\s+`)
)

// Mask replaces variable tokens (addresses, numbers, ids, timestamps, long
// quoted strings) with placeholders so that similar lines produce the same
// template. Words without digits are never touched, and digits glued to a
// preceding letter or underscore (eth0, sda1, python3.11) stay: those are
// stable identifiers.
func Mask(s string) string {
	if s == "" {
		return s
	}
	hasDigit := strings.ContainsAny(s, "0123456789")
	if hasDigit {
		if len(s) >= 36 && strings.Contains(s, "-") {
			s = reUUID.ReplaceAllString(s, PhUUID)
		}
		if strings.Contains(s, ":") || strings.Contains(s, "-") || strings.Contains(s, "/") {
			s = reTS.ReplaceAllString(s, PhTS)
		}
	}
	if strings.Contains(s, "@") {
		s = reEmail.ReplaceAllString(s, PhEmail)
	}
	if hasDigit || strings.Contains(s, "::") {
		s = maskAddrs(s)
	}
	if !hasDigit {
		return maskTail(s)
	}
	if strings.Contains(s, "0x") || strings.Contains(s, "0X") {
		s = reHex0x.ReplaceAllString(s, PhHex)
	}
	s = replaceFunc(reHexN, s, func(m string) string {
		if hasDigitAndLetter(m) {
			return PhHex
		}
		return m
	}, guardPrev)
	s = maskID(s)
	s = replaceFunc(reDur, s, func(string) string { return PhDur }, guardPrev)
	s = replaceFunc(reNum, s, func(string) string { return PhNum }, guardPrev)
	return maskTail(s)
}

// maskTail applies the string-level steps shared by all inputs.
func maskTail(s string) string {
	if len(s) > longQuoted && strings.Count(s, `"`) >= 2 {
		s = maskQuoted(s)
	}
	return s
}

// maskQuoted replaces the content of long double-quoted strings, pairing
// quotes left to right.
func maskQuoted(s string) string {
	var sb strings.Builder
	for {
		i := strings.IndexByte(s, '"')
		if i < 0 {
			break
		}
		j := strings.IndexByte(s[i+1:], '"')
		if j < 0 {
			break
		}
		sb.WriteString(s[:i+1])
		if j > longQuoted {
			sb.WriteString(PhStr)
		} else {
			sb.WriteString(s[i+1 : i+1+j])
		}
		sb.WriteByte('"')
		s = s[i+j+2:]
	}
	sb.WriteString(s)
	return sb.String()
}

// maskAddrs masks MAC, IPv4 and IPv6 addresses (with optional port/prefix).
func maskAddrs(s string) string {
	if strings.Count(s, ":") >= 5 {
		s = reMAC.ReplaceAllString(s, PhMAC)
	}
	if strings.Contains(s, ".") {
		s = replaceFunc(reIPv4, s, func(m string) string {
			ip := m
			if i := strings.IndexAny(ip, "/:"); i >= 0 {
				ip = ip[:i]
			}
			if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
				return PhIP
			}
			return m
		}, guardNone)
	}
	if strings.Count(s, ":") >= 2 {
		s = replaceFunc(reIPv6, s, maskIPv6, guardBoth)
	}
	return s
}

func maskIPv6(m string) string {
	core := m
	if strings.HasPrefix(core, "[") { // [addr]:port, the port is dropped too
		if i := strings.LastIndex(core, "]"); i > 0 {
			core = core[1:i]
		}
	}
	trail := ""
	for core != "" && (core[len(core)-1] == ':' || core[len(core)-1] == '.') {
		trail = core[len(core)-1:] + trail
		core = core[:len(core)-1]
	}
	if strings.Count(core, ":") < 2 || len(core) < 3 {
		return m
	}
	if i := strings.IndexByte(core, '%'); i >= 0 {
		core = core[:i]
	}
	if a, err := netip.ParseAddr(core); err != nil || !a.Is6() {
		return m
	}
	return PhIP + trail
}

// maskID replaces long high-entropy tokens (keys, fingerprints, hashes).
func maskID(s string) string {
	if len(s) < 24 {
		return s
	}
	return replaceFunc(reID, s, func(m string) string {
		if m[0] == '/' || m[0] == '.' {
			return m
		}
		d, l := 0, 0
		for i := 0; i < len(m); i++ {
			switch c := m[i]; {
			case c >= '0' && c <= '9':
				d++
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
				l++
			}
		}
		if d >= 4 && l >= 4 {
			return PhID
		}
		return m
	}, guardNone)
}

func hasDigitAndLetter(s string) bool {
	d, l := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			d = true
		case c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			l = true
		}
	}
	return d && l
}

// Edge guards for replaceFunc: a match glued to an identifier byte (letter,
// digit or underscore) on the checked side is left alone.
const (
	guardNone = iota
	guardPrev
	guardBoth
)

func replaceFunc(re *regexp.Regexp, s string, fn func(string) string, guard int) string {
	idx := re.FindAllStringIndex(s, -1)
	if len(idx) == 0 {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	last := 0
	for _, m := range idx {
		a, b := m[0], m[1]
		if a < last {
			continue
		}
		sb.WriteString(s[last:a])
		last = b
		glued := guard != guardNone && a > 0 && isIdentByte(s[a-1])
		if guard == guardBoth && b < len(s) && (isIdentByte(s[b]) || (s[b] >= '0' && s[b] <= '9')) {
			glued = true
		}
		if glued {
			sb.WriteString(s[a:b])
			continue
		}
		sb.WriteString(fn(s[a:b]))
	}
	sb.WriteString(s[last:])
	return sb.String()
}

func isIdentByte(c byte) bool {
	return c == '_' || c == protectMark || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

// collapse trims s and squeezes runs of whitespace into one space.
func collapse(s string) string {
	return reSpace.ReplaceAllString(strings.TrimSpace(s), " ")
}
