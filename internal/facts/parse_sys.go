package facts

import (
	"regexp"
	"strconv"
	"strings"
)

var skipFS = map[string]bool{
	"tmpfs": true, "devtmpfs": true, "overlay": true, "squashfs": true,
	"proc": true, "sysfs": true, "devpts": true, "cgroup": true, "cgroup2": true,
	"efivarfs": true, "ramfs": true, "shm": true, "udev": true, "none": true,
	"fuse.lxcfs": true, "nsfs": true, "tracefs": true, "debugfs": true,
	"securityfs": true, "pstore": true, "bpf": true, "autofs": true,
	"fuse.snapfuse": true, "fuse.gvfsd-fuse": true, "fuse.portal": true,
}

var skipMountPrefix = []string{"/dev", "/run", "/sys", "/proc", "/snap", "/var/lib/docker/", "/var/lib/containers/"}

// parseDisks reads `df -PkT` (or `df -Pk` on busybox, no Type column).
func parseDisks(s string) []Disk {
	var out []Disk
	hasType := false
	for i, l := range lines(s) {
		fl := strings.Fields(l)
		if i == 0 && len(fl) > 1 && fl[0] == "Filesystem" {
			hasType = fl[1] == "Type"
			continue
		}
		var dev, fs string
		var rest []string
		if hasType {
			if len(fl) < 7 {
				continue
			}
			dev, fs, rest = fl[0], fl[1], fl[2:]
		} else {
			if len(fl) < 6 {
				continue
			}
			dev, rest = fl[0], fl[1:]
		}
		size, e1 := strconv.ParseUint(rest[0], 10, 64)
		used, e2 := strconv.ParseUint(rest[1], 10, 64)
		pct, e3 := strconv.Atoi(strings.TrimSuffix(rest[3], "%"))
		if e1 != nil || e2 != nil || e3 != nil || size == 0 {
			continue
		}
		mount := strings.Join(rest[4:], " ")
		if skipDisk(dev, fs, mount) {
			continue
		}
		out = append(out, Disk{Mount: mount, FS: fs, Size: size * 1024, Used: used * 1024, Pct: pct})
	}
	return out
}

func skipDisk(dev, fs, mount string) bool {
	if skipFS[fs] || (fs == "" && skipFS[dev]) {
		return true
	}
	for _, p := range skipMountPrefix {
		if mount == p || strings.HasPrefix(mount, p+"/") || (strings.HasSuffix(p, "/") && strings.HasPrefix(mount, p)) {
			return true
		}
	}
	return false
}

var (
	mdHead   = regexp.MustCompile(`^(md\d+)\s*:\s*(\S+)\s*(.*)$`)
	mdLevel  = regexp.MustCompile(`^(raid\d+|linear|multipath)$`)
	mdStatus = regexp.MustCompile(`\[(\d+)/(\d+)\]\s*\[([U_]+)\]`)
)

// parseRaid summarizes /proc/mdstat.
func parseRaid(s string) []Raid {
	var out []Raid
	cur := -1
	for _, l := range lines(s) {
		if m := mdHead.FindStringSubmatch(l); m != nil {
			r := Raid{Name: m[1], State: "ok"}
			for _, w := range strings.Fields(m[3]) {
				if mdLevel.MatchString(w) {
					r.Level = w
					break
				}
			}
			if m[2] == "inactive" {
				r.State, r.Degraded = "inactive", true
			}
			out = append(out, r)
			cur = len(out) - 1
			continue
		}
		if cur < 0 {
			continue
		}
		r := &out[cur]
		if m := mdStatus.FindStringSubmatch(l); m != nil && strings.Contains(m[3], "_") {
			r.State, r.Degraded = "degraded", true
		}
		if strings.Contains(l, "resync") || strings.Contains(l, "recovery") || strings.Contains(l, "reshape") {
			if !r.Degraded {
				r.State = "resync"
			} else {
				r.State = "degraded, rebuilding"
			}
		}
	}
	return out
}

var procRe = regexp.MustCompile(`users:\(\("([^"]+)"`)

// parsePorts reads `ss -tlnp` (header optional), deduplicating by
// proto/port/process/publicness.
func parsePorts(s string) []Port {
	var out []Port
	seen := map[string]bool{}
	for _, l := range lines(s) {
		fl := strings.Fields(l)
		if len(fl) < 5 || fl[0] == "State" {
			continue
		}
		addr, port, ok := splitHostPort(fl[3])
		if !ok {
			continue
		}
		p := Port{Proto: "tcp", Addr: addr, Port: port, Public: isPublic(addr)}
		if m := procRe.FindStringSubmatch(l); m != nil {
			p.Proc = m[1]
		}
		key := p.Addr + "|" + strconv.Itoa(p.Port) + "|" + p.Proc
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

func splitHostPort(s string) (string, int, bool) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil {
		return "", 0, false
	}
	return strings.Trim(s[:i], "[]"), port, true
}

func isPublic(addr string) bool {
	if i := strings.Index(addr, "%"); i >= 0 { // 127.0.0.53%lo
		addr = addr[:i]
	}
	return !(strings.HasPrefix(addr, "127.") || addr == "::1")
}

// parseDocker reads "name|state|status" lines; nil when docker is absent or
// produced nothing (daemon down).
func parseDocker(s string) *Docker {
	ls := lines(s)
	if len(ls) == 0 {
		return nil
	}
	d := &Docker{}
	for _, l := range ls {
		p := strings.SplitN(l, "|", 3)
		if len(p) < 3 {
			continue
		}
		d.Total++
		state, status := p[1], strings.ToLower(p[2])
		if state == "running" {
			d.Running++
		}
		if state == "restarting" || state == "dead" || strings.Contains(status, "unhealthy") {
			d.Bad = append(d.Bad, p[0])
		}
	}
	if d.Total == 0 {
		return nil
	}
	return d
}
