package facts

import (
	"bytes"
	"path"
	"strconv"
	"strings"
	"time"
)

const sectionMark = "\x1eS "

// Parse turns the raw output of Script into Facts. It never fails: malformed
// or missing sections are skipped.
func Parse(raw []byte) *Facts {
	f := &Facts{Upgradable: -1}
	secs := splitSections(raw)

	f.Hostname = firstLine(secs["host"])
	f.OS = strings.Trim(firstLine(secs["os"]), `"'`)
	f.Kernel = firstLine(secs["kernel"])
	f.Uptime = parseUptime(secs["uptime"])
	f.Load = parseLoad(secs["load"])
	f.CPUs, _ = strconv.Atoi(firstLine(secs["cpus"]))
	parseMem(f, secs["mem"])
	f.Disks = parseDisks(secs["disk"])
	f.Raid = parseRaid(secs["raid"])
	f.FailedUnits = parseFailed(secs["failed"])
	f.TopCPU = parseProcs(secs["topcpu"])
	f.TopMem = parseProcs(secs["topmem"])
	f.Ports = parsePorts(secs["ports"])
	f.Docker = parseDocker(secs["docker"])
	f.RebootRequired = firstLine(secs["reboot"]) == "yes"
	f.Upgradable = parseUpdates(secs["updates"])
	if v := firstLine(secs["ntp"]); strings.HasPrefix(v, "NTPSynchronized=") {
		b := strings.TrimPrefix(v, "NTPSynchronized=") == "yes"
		f.NTPSynced = &b
	}
	for _, l := range lines(secs["errors"]) {
		f.Errors = append(f.Errors, truncate(l, 160))
	}
	f.Bwrap = firstLine(secs["bwrap"]) == "yes"
	return f
}

func splitSections(raw []byte) map[string]string {
	out := map[string]string{}
	for _, chunk := range bytes.Split(raw, []byte(sectionMark))[1:] {
		name, body, _ := strings.Cut(string(chunk), "\n")
		out[strings.TrimSpace(name)] = body
	}
	return out
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func firstLine(s string) string {
	if l := lines(s); len(l) > 0 {
		return l[0]
	}
	return ""
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func parseUptime(s string) time.Duration {
	f := strings.Fields(firstLine(s))
	if len(f) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return time.Duration(v * float64(time.Second))
}

func parseLoad(s string) (l [3]float64) {
	f := strings.Fields(firstLine(s))
	for i := 0; i < 3 && i < len(f); i++ {
		l[i], _ = strconv.ParseFloat(f[i], 64)
	}
	return l
}

func parseMem(f *Facts, s string) {
	m := map[string]uint64{}
	for _, l := range lines(s) {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		fl := strings.Fields(v)
		if len(fl) == 0 {
			continue
		}
		n, err := strconv.ParseUint(fl[0], 10, 64)
		if err == nil {
			m[k] = n * 1024
		}
	}
	f.MemTotal = m["MemTotal"]
	avail, ok := m["MemAvailable"]
	if !ok {
		avail = m["MemFree"] + m["Buffers"] + m["Cached"]
	}
	if f.MemTotal > avail {
		f.MemUsed = f.MemTotal - avail
	}
	f.SwapTotal = m["SwapTotal"]
	if f.SwapTotal > m["SwapFree"] {
		f.SwapUsed = f.SwapTotal - m["SwapFree"]
	}
}

func parseFailed(s string) []string {
	var out []string
	for _, l := range lines(s) {
		fl := strings.Fields(strings.TrimLeft(l, "●* "))
		if len(fl) > 0 {
			out = append(out, fl[0])
		}
	}
	return out
}

func parseProcs(s string) []Proc {
	var out []Proc
	for _, l := range lines(s) {
		fl := strings.Fields(l)
		if len(fl) < 5 {
			continue
		}
		pid, err := strconv.Atoi(fl[0])
		if err != nil {
			continue
		}
		cpu, _ := strconv.ParseFloat(fl[2], 64)
		mem, _ := strconv.ParseFloat(fl[3], 64)
		out = append(out, Proc{
			PID: pid, User: fl[1], CPU: cpu, Mem: mem,
			Cmd: path.Base(strings.Join(fl[4:], " ")),
		})
	}
	return out
}

func parseUpdates(s string) int {
	for _, l := range lines(s) {
		fl := strings.Fields(l)
		if len(fl) == 0 {
			continue
		}
		if n, err := strconv.Atoi(fl[0]); err == nil {
			return n
		}
	}
	return -1
}
