package logpat

import (
	"regexp"
	"strings"
)

// Internet scanners hammer every public sshd. These lines say nothing about
// the health of the host, so summaries may fold them into one counter.
var reSSHNoise = regexp.MustCompile(strings.Join([]string{
	`kex_exchange_identification`,
	`banner exchange`,
	`\[preauth\]`,
	`^Invalid user `,
	`^Connection (?:reset|closed) by `,
	`^Unable to negotiate `,
	`^Did not receive identification string`,
	`^Bad protocol version identification`,
	`^Protocol major versions differ`,
	`^Timeout before authentication`,
}, "|"))

// IsSSHScannerNoise reports whether an sshd message is typical pre-auth
// scanner noise: failed key exchange, banner problems, resets and closes
// before authentication, probes for invalid users.
func IsSSHScannerNoise(source, msg string) bool {
	if source != "" && source != "sshd" && source != "sshd-session" {
		return false
	}
	return reSSHNoise.MatchString(msg)
}
