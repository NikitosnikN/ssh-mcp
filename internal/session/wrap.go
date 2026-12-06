package session

import (
	"regexp"
	"sort"
	"strings"
)

// ExitCwdGone is the exit status the wrapper uses when cd into the session
// cwd fails.
const ExitCwdGone = 201

var reEnvKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidEnvKey reports whether k is a valid shell variable name.
func ValidEnvKey(k string) bool { return reEnvKey.MatchString(k) }

// Quote single-quotes s for a POSIX shell.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// quoteCwd quotes a directory, keeping a leading ~ expandable.
func quoteCwd(cwd string) string {
	switch {
	case cwd == "~":
		return `"$HOME"`
	case strings.HasPrefix(cwd, "~/"):
		return `"$HOME"/` + Quote(cwd[2:])
	}
	return Quote(cwd)
}

// Prefix returns the cd/export preamble of a wrapped command, or "" when
// there is nothing to set. Invalid env keys are skipped; callers validate
// them with ValidEnvKey beforehand.
func Prefix(cwd string, env map[string]string) string {
	var sb strings.Builder
	if cwd != "" {
		sb.WriteString("cd -- " + quoteCwd(cwd) + " || exit 201\n")
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		if ValidEnvKey(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		sb.WriteString("export " + k + "=" + Quote(env[k]) + "\n")
	}
	return sb.String()
}

// Trailer framing: \036SSHMCP <pwd>\036 written to stderr after the command.
const (
	trailerPrefix = "\x1eSSHMCP "
	trailerEnd    = '\x1e'
	// pidPrefix frames the pid marker the wrapper writes to stderr first.
	pidPrefix = "\x1eSSHMCP-PID "
)

// pidMarker announces the shell's pid so the command can be killed through a
// second channel when sshd ignores signal requests (it does for root).
const pidMarker = "printf '\\036SSHMCP-PID %s\\036' \"$$\" >&2\n"

// Wrap builds the script that is sent to the host for one command: it
// announces its pid, enters cwd, exports env, runs cmd and reports the final directory in a
// stderr trailer (see TrailerFilter) while preserving the exit status.
func Wrap(cwd string, env map[string]string, cmd string) string {
	return pidMarker + Prefix(cwd, env) + cmd +
		"\n__rc=$?; printf '\\036SSHMCP %s\\036' \"$PWD\" >&2; exit $__rc"
}
