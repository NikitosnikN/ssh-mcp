package facts

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Render returns the compact multi-line text form. Empty sections are omitted.
func (f *Facts) Render() string {
	var lines []string
	add := func(s string) {
		if s != "" {
			lines = append(lines, s)
		}
	}
	add(f.headline())
	add(f.memLine())
	add(f.diskLine())
	add(f.raidLine())
	add(f.portsLine())
	add(f.dockerLine())
	if len(f.FailedUnits) > 0 {
		add("failed units: " + strings.Join(f.FailedUnits, ", "))
	}
	add(procLine("top cpu", f.TopCPU, func(p Proc) float64 { return p.CPU }))
	add(procLine("top mem", f.TopMem, func(p Proc) float64 { return p.Mem }))
	add(f.pendingLine())
	for _, e := range f.Errors {
		add("err: " + e)
	}
	return strings.Join(lines, "\n")
}

func (f *Facts) headline() string {
	var p []string
	if f.Hostname != "" {
		p = append(p, f.Hostname)
	}
	if f.OS != "" {
		p = append(p, f.OS)
	}
	if f.Kernel != "" {
		p = append(p, f.Kernel)
	}
	if f.Uptime > 0 {
		p = append(p, "up "+humanDur(f.Uptime))
	}
	if f.Load != [3]float64{} {
		p = append(p, fmt.Sprintf("load %.2f/%.2f/%.2f", f.Load[0], f.Load[1], f.Load[2]))
	}
	if f.CPUs > 0 {
		p = append(p, "cpu"+strconv.Itoa(f.CPUs))
	}
	if f.NTPSynced != nil && !*f.NTPSynced {
		p = append(p, "ntp UNSYNCED")
	}
	if f.Bwrap {
		p = append(p, "bwrap")
	}
	return strings.Join(p, " ")
}

func (f *Facts) memLine() string {
	if f.MemTotal == 0 {
		return ""
	}
	s := "mem " + sizePair(f.MemUsed, f.MemTotal)
	if f.SwapTotal > 0 {
		s += " swap " + sizePair(f.SwapUsed, f.SwapTotal)
	} else {
		s += " swap 0"
	}
	return s
}

func (f *Facts) diskLine() string {
	var p []string
	for _, d := range f.Disks {
		s := fmt.Sprintf("%s %s/%s %d%%", d.Mount, humanSize(d.Used), humanSize(d.Size), d.Pct)
		if d.Pct >= 85 {
			s += " !"
		}
		p = append(p, s)
	}
	if len(p) == 0 {
		return ""
	}
	return "disk " + strings.Join(p, " | ")
}

func (f *Facts) raidLine() string {
	var p []string
	for _, r := range f.Raid {
		s := r.Name + " " + r.Level + " " + r.State
		if r.Degraded {
			s += " !"
		}
		p = append(p, strings.Join(strings.Fields(s), " "))
	}
	if len(p) == 0 {
		return ""
	}
	return "raid " + strings.Join(p, ", ")
}

func (f *Facts) portsLine() string {
	group := func(public bool) string {
		byProc := map[string][]int{}
		var order []string
		for _, p := range f.Ports {
			if p.Public != public {
				continue
			}
			if _, ok := byProc[p.Proc]; !ok {
				order = append(order, p.Proc)
			}
			if !containsInt(byProc[p.Proc], p.Port) {
				byProc[p.Proc] = append(byProc[p.Proc], p.Port)
			}
		}
		var parts []string
		for _, proc := range order {
			ports := byProc[proc]
			sort.Ints(ports)
			strs := make([]string, len(ports))
			for i, n := range ports {
				strs[i] = strconv.Itoa(n)
			}
			parts = append(parts, strings.TrimSpace(strings.Join(strs, ",")+" "+proc))
		}
		return strings.Join(parts, ", ")
	}
	pub, loc := group(true), group(false)
	var segs []string
	if pub != "" {
		segs = append(segs, "public: "+pub)
	}
	if loc != "" {
		segs = append(segs, "local: "+loc)
	}
	if len(segs) == 0 {
		return ""
	}
	return "ports " + strings.Join(segs, " | ")
}

func containsInt(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func (f *Facts) dockerLine() string {
	if f.Docker == nil {
		return ""
	}
	s := fmt.Sprintf("docker %d/%d running", f.Docker.Running, f.Docker.Total)
	if len(f.Docker.Bad) > 0 {
		s += "; unhealthy: " + strings.Join(f.Docker.Bad, ", ")
	}
	return s
}

func procLine(label string, ps []Proc, val func(Proc) float64) string {
	if len(ps) == 0 {
		return ""
	}
	p := make([]string, len(ps))
	for i, x := range ps {
		p[i] = fmt.Sprintf("%d %s %s%%", x.PID, x.Cmd, trimFloat(val(x)))
	}
	return label + ": " + strings.Join(p, ", ")
}

func (f *Facts) pendingLine() string {
	var p []string
	if f.RebootRequired {
		p = append(p, "reboot required")
	}
	if f.Upgradable > 0 {
		p = append(p, fmt.Sprintf("%d upgradable", f.Upgradable))
	}
	if len(p) == 0 {
		return ""
	}
	return "pending: " + strings.Join(p, ", ")
}

func trimFloat(v float64) string {
	if v >= 10 {
		return strconv.FormatFloat(v, 'f', 0, 64)
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func humanDur(d time.Duration) string {
	switch {
	case d >= 24*time.Hour:
		return strconv.Itoa(int(d/(24*time.Hour))) + "d"
	case d >= time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + "h"
	default:
		return strconv.Itoa(int(d/time.Minute)) + "m"
	}
}

// humanSize formats bytes with a binary 1-3 significant digit style (6.4G, 61G, 1.8T).
func humanSize(n uint64) string {
	units := []string{"B", "K", "M", "G", "T", "P"}
	v := float64(n)
	i := 0
	for v >= 1000 && i < len(units)-1 { // 1000 avoids "1023M"-style output
		v /= 1024
		i++
	}
	if n == 0 {
		return "0"
	}
	if v >= 10 || i == 0 {
		return fmt.Sprintf("%.0f%s", v, units[i])
	}
	return strings.Replace(fmt.Sprintf("%.1f%s", v, units[i]), ".0", "", 1)
}

// sizePair renders used/total with a single unit suffix when both share it.
func sizePair(used, total uint64) string {
	u, t := humanSize(used), humanSize(total)
	if u != "0" && u[len(u)-1] == t[len(t)-1] {
		u = u[:len(u)-1]
	}
	return u + "/" + t
}
