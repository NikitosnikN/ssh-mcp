// Package facts collects a compact host health snapshot (the overview tool)
// in one remote round-trip and renders it as terse text or JSON.
package facts

// Script returns a POSIX sh script that prints the raw facts. Output is a
// sequence of sections, each starting with a line "\x1eS <name>". Every probe
// is optional: a missing tool or file leaves the section empty. The script
// only reads state and never writes. Callers must run it via "sh -c <quoted>"
// (Collect does this) because the login shell on the target may not be POSIX.
func Script() string { return script }

const script = `
LC_ALL=C; export LC_ALL
S() { printf '\036S %s\n' "$1"; }
has() { command -v "$1" >/dev/null 2>&1; }
T() { if has timeout; then timeout 5 "$@"; else "$@"; fi; }

S host
hostname 2>/dev/null || uname -n 2>/dev/null

S os
if [ -r /etc/os-release ]; then
  while IFS= read -r l; do
    case "$l" in PRETTY_NAME=*) printf '%s\n' "${l#PRETTY_NAME=}"; break;; esac
  done < /etc/os-release
fi 2>/dev/null

S kernel
uname -r 2>/dev/null

S uptime
cat /proc/uptime 2>/dev/null

S load
cat /proc/loadavg 2>/dev/null

S cpus
if has nproc; then nproc 2>/dev/null; else grep -c '^processor' /proc/cpuinfo 2>/dev/null; fi

S mem
grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null

S disk
if has df; then df -PkT 2>/dev/null || df -Pk 2>/dev/null; fi

S raid
cat /proc/mdstat 2>/dev/null

S failed
if has systemctl; then
  T systemctl list-units --state=failed --no-legend --plain --no-pager 2>/dev/null
fi

# P <sort key> <sort column>: GNU ps sorts itself, others fall back to sort(1).
P() {
  ps -eo pid=,user=,pcpu=,pmem=,comm= --sort="-$1" 2>/dev/null ||
    ps -eo pid=,user=,pcpu=,pmem=,comm= 2>/dev/null | sort -k"$2" -rn
}

S topcpu
if has ps; then P pcpu 3 | head -n 5; fi

S topmem
if has ps; then P pmem 4 | head -n 5; fi

S ports
if has ss; then T ss -tlnp 2>/dev/null; fi

S docker
if has docker; then
  T docker ps -a --format '{{.Names}}|{{.State}}|{{.Status}}' 2>/dev/null
fi

S reboot
[ -e /var/run/reboot-required ] && echo yes

S updates
cat /var/lib/update-notifier/updates-available 2>/dev/null

S ntp
if has timedatectl; then T timedatectl show -p NTPSynchronized 2>/dev/null; fi

S errors
if has journalctl; then
  T journalctl -p err --since -1h -n 200 -o short --no-pager 2>/dev/null
fi

S bwrap
if has bwrap; then echo yes; fi
exit 0
`
