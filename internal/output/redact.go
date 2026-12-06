package output

import (
	"regexp"
	"strings"
)

// RedactedMark replaces secrets in shaped output.
const RedactedMark = "«redacted»"

var (
	rePEM = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)`)
	reTok = regexp.MustCompile(strings.Join([]string{
		`\bA[KS]IA[0-9A-Z]{16}\b`,
		`\bgh[pousr]_[A-Za-z0-9]{20,}`,
		`\bgithub_pat_[A-Za-z0-9_]{20,}`,
		`\bxox[abprs]-[A-Za-z0-9-]{8,}`,
		`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*`,
	}, "|"))
	reBearer = regexp.MustCompile(`(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	reKV     = regexp.MustCompile(`(?i)((?:pass(?:word|wd)|secret)\w*["']?\s*[=:]\s*)("[^"\n]*"|'[^'\n]*'|[^\s"',;]+)`)
	reEnv    = regexp.MustCompile(`\b([A-Z][A-Z0-9_]*)=("[^"\n]*"|'[^'\n]*'|\S+)`)
)

// Redact replaces well-known secret formats in s with «redacted».
func Redact(s string) string {
	if strings.Contains(s, "-----BEGIN") {
		s = rePEM.ReplaceAllString(s, RedactedMark)
	}
	s = reTok.ReplaceAllString(s, RedactedMark)
	if strings.Contains(s, "earer") || strings.Contains(s, "EARER") {
		s = reBearer.ReplaceAllString(s, "${1}"+RedactedMark)
	}
	s = reKV.ReplaceAllStringFunc(s, func(m string) string {
		sm := reKV.FindStringSubmatch(m)
		if strings.Contains(sm[2], RedactedMark) {
			return m
		}
		return sm[1] + RedactedMark
	})
	if strings.Contains(s, "=") {
		s = reEnv.ReplaceAllStringFunc(s, func(m string) string {
			sm := reEnv.FindStringSubmatch(m)
			if !secretEnvName(sm[1]) || strings.Contains(sm[2], RedactedMark) {
				return m
			}
			return sm[1] + "=" + RedactedMark
		})
	}
	return s
}

func secretEnvName(n string) bool {
	if strings.Contains(n, "PASSWORD") || strings.Contains(n, "PASSWD") {
		return true
	}
	for _, suf := range []string{"_TOKEN", "_SECRET", "_KEY", "TOKEN", "SECRET"} {
		if strings.HasSuffix(n, suf) {
			return true
		}
	}
	return false
}
