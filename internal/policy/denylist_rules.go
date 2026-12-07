package policy

import (
	"path"
	"strings"
)

// dlRule judges one command; a holds its arguments (without the name).
type dlRule func(w *denyWalker, a []string)

var dlRules map[string]dlRule

func init() {
	dlRules = map[string]dlRule{
		"rm": dlRm, "dd": dlDD, "mke2fs": dlMkfs, "mkdosfs": dlMkfs, "mkntfs": dlMkfs,
		"wipefs": dlWipefs, "shred": dlAlways("shred", "overwrites data irrecoverably"),
		"blkdiscard": dlAlways("blkdiscard", "discards all data on a block device"),
		"fdisk":      dlPartTool, "sfdisk": dlPartTool, "gdisk": dlPartTool, "sgdisk": dlPartTool,
		"cfdisk": dlPartTool, "parted": dlParted, "mdadm": dlMdadm,
		"pvremove": dlAlways("lvm", "removes LVM physical volume labels"),
		"vgremove": dlAlways("lvm", "removes an LVM volume group"),
		"lvremove": dlAlways("lvm", "removes an LVM logical volume"),
		"zpool":    dlZfs, "zfs": dlZfs, "cryptsetup": dlCryptsetup,
		"chmod": dlChown, "chown": dlChown, "chgrp": dlChown,
		"mv": dlMvCp, "cp": dlMvCp, "tee": dlTee, "truncate": dlTruncate,
		"sysctl": dlSysctl, "kill": dlKill, "killall5": dlAlways("killall5", "kills every process"),
	}
	dlRegisterSys()
	dlRegisterApps()
}

func dlRuleFor(name string) dlRule {
	if strings.HasPrefix(name, "mkfs") {
		return dlMkfs
	}
	return dlRules[name]
}

// dlAlways confirms every use of a command.
func dlAlways(rule, reason string) dlRule {
	return func(w *denyWalker, _ []string) {
		w.deny(rule, w.cur+" "+reason, "confirm only if this is intended")
	}
}

// dlPos returns the positional words, skipping the values of valued flags.
func dlPos(a []string, valued ...string) []string { return positional(a, valued, len(a)+1) }

func dlRm(w *denyWalker, a []string) {
	if hasFlag(a, "--no-preserve-root") {
		w.deny("no-preserve-root", "rm --no-preserve-root disables the protection of /", "drop --no-preserve-root")
		return
	}
	rec := hasAny(a, "-r", "-R", "--recursive")
	for _, p := range nonFlags(a) {
		if rec {
			if why := dlPathRisk(p, dlPathOpts{maxDepth: 2, rel: true, dyn: true}); why != "" {
				w.deny("recursive-top-level", "recursive delete of "+why+" ("+shorten(p)+")",
					"delete a more specific path, e.g. a subdirectory deeper than two levels")
				return
			}
		}
		if dlCritical(p) {
			w.deny("critical-file", "deleting "+shorten(p)+" can break the host", "confirm only if this is intended")
			return
		}
	}
}

func dlDD(w *denyWalker, a []string) {
	for _, x := range a {
		v, ok := strings.CutPrefix(x, "of=")
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(v, dynMark):
			w.deny("of-dynamic", "dd writes to a target built at run time", "write the target literally")
			return
		case strings.HasPrefix(v, "/dev/") && !dlSafeDev(v):
			w.deny("of-device", "dd writes directly to the device "+v, "write to a file instead, or confirm the device")
			return
		}
	}
}

func dlSafeDev(p string) bool {
	switch p {
	case "/dev/null", "/dev/zero", "/dev/full", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/tty":
		return true
	}
	return strings.HasPrefix(p, "/dev/shm/") || strings.HasPrefix(p, "/dev/fd/") || strings.HasPrefix(p, "/dev/pts/")
}

func dlMkfs(w *denyWalker, _ []string) {
	w.deny("mkfs", w.cur+" creates a filesystem and destroys the data on the device", "confirm the device")
}

// dlWipefs: without -a/-o wipefs only lists signatures.
func dlWipefs(w *denyWalker, a []string) {
	if hasAny(a, "-n", "--no-act") || !hasAny(a, "-a", "--all", "-o", "--offset") {
		return
	}
	w.deny("wipefs", "wipefs erases filesystem signatures", "confirm the device")
}

// dlPartTool: partitioning tools are fine in list-only mode.
func dlPartTool(w *denyWalker, a []string) {
	listOnly := false
	switch w.cur {
	case "fdisk":
		listOnly = hasAny(a, "-l", "--list", "-s", "--getsz", "-V", "--version", "-h", "--help")
	case "sfdisk":
		listOnly = hasAny(a, "-l", "--list", "-s", "--show-size", "-d", "--dump", "-V", "--verify", "-F", "--list-free", "-J", "--json")
	case "gdisk", "cfdisk":
		listOnly = w.cur == "gdisk" && hasAny(a, "-l")
	case "sgdisk":
		listOnly = dlSgdiskReadOnly(a)
	}
	if !listOnly {
		w.deny("partition", w.cur+" can change the partition table", "use "+w.cur+" -l (list only) or confirm the change")
	}
}

func dlSgdiskReadOnly(a []string) bool {
	seen := false
	for _, x := range a {
		if !strings.HasPrefix(x, "-") {
			continue
		}
		switch x {
		case "-p", "--print", "-v", "--verify", "-E", "--end-of-largest", "-F", "--first-in-largest",
			"-i", "--info", "-D", "--first-aligned-in-largest":
			seen = true
		default:
			if !strings.HasPrefix(x, "-i") {
				return false
			}
			seen = true
		}
	}
	return seen
}

var dlPartedWrite = []string{"mklabel", "mktable", "mkpart", "mkpartfs", "rm", "resizepart", "resize", "move",
	"name", "set", "toggle", "rescue", "cp", "disk_set", "disk_toggle", "fix"}

func dlParted(w *denyWalker, a []string) {
	if hasAny(a, "-l", "--list", "-h", "--help", "-v", "--version") {
		return
	}
	var cmds []string
	for _, p := range dlPos(a, "-a", "--align") {
		if !strings.HasPrefix(p, "/") {
			cmds = append(cmds, p)
		}
	}
	interactive := len(cmds) == 0
	for _, c := range cmds {
		if contains(dlPartedWrite, c) {
			interactive = true
		}
	}
	if interactive {
		w.deny("partition", "parted can change the partition table", "use parted -l or parted <dev> print, or confirm the change")
	}
}

func dlMdadm(w *denyWalker, a []string) {
	if hasAny(a, "--stop", "--remove", "--fail", "--zero-superblock", "--create", "--set-faulty", "-S", "-r", "-f", "-C") {
		w.deny("array", "mdadm changes or stops a RAID array", "confirm the array")
	}
}

func dlZfs(w *denyWalker, a []string) {
	if p := dlPos(a); len(p) > 0 && p[0] == "destroy" {
		w.deny("destroy", w.cur+" destroy removes data irrecoverably", "confirm the target")
	}
}

func dlCryptsetup(w *denyWalker, a []string) {
	if p := dlPos(a); len(p) > 0 && contains([]string{"luksFormat", "luksErase", "erase", "luksKillSlot", "luksRemoveKey", "reencrypt"}, p[0]) {
		w.deny("luks", "cryptsetup "+p[0]+" can make the volume unreadable", "confirm the device")
	}
}

// dlChown covers chmod/chown/chgrp -R.
func dlChown(w *denyWalker, a []string) {
	if !hasAny(a, "-R", "--recursive") {
		return
	}
	for _, p := range dlModeOperands(a, w.cur == "chmod") {
		if why := dlPathRisk(p, dlPathOpts{maxDepth: 1, dyn: true}); why != "" {
			w.deny("recursive-top-level", "recursive "+w.cur+" on "+why+" ("+shorten(p)+")",
				"apply it to a more specific directory")
			return
		}
	}
}

// dlModeOperands returns the file operands of chmod/chown/chgrp: the first
// operand (mode, owner or group) is dropped unless --reference is used.
func dlModeOperands(a []string, chmod bool) []string {
	var ops []string
	dd := false
	for _, x := range a {
		switch {
		case dd:
			ops = append(ops, x)
		case x == "--":
			dd = true
		case strings.HasPrefix(x, "-") && x != "-" && (!chmod || !dlModeLike(x)):
		default:
			ops = append(ops, x)
		}
	}
	if !hasFlag(a, "--reference") && len(ops) > 0 {
		ops = ops[1:]
	}
	return ops
}

// dlModeLike reports a symbolic chmod mode that starts with '-' (-x, -rw).
func dlModeLike(x string) bool {
	return len(x) > 1 && strings.Trim(x[1:], "rwxXstugo,+=-") == ""
}

// dlCritical reports files whose replacement or removal breaks the host.
func dlCritical(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	c := path.Clean(p)
	switch c {
	case "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group", "/etc/sudoers", "/etc/fstab",
		"/etc/ssh/sshd_config", "/boot":
		return true
	}
	return strings.HasPrefix(c, "/boot/") || strings.HasPrefix(c, "/etc/sudoers.d/")
}

// dlMvCp: mv/cp onto critical files; mv away from them.
func dlMvCp(w *denyWalker, a []string) {
	var ops []string
	target := ""
	for i := 0; i < len(a); i++ {
		x := a[i]
		switch {
		case x == "--":
			ops = append(ops, a[i+1:]...)
			i = len(a)
		case x == "-t" || x == "--target-directory":
			if i+1 < len(a) {
				target = a[i+1]
				i++
			}
		case strings.HasPrefix(x, "--target-directory="):
			target = strings.TrimPrefix(x, "--target-directory=")
		case strings.HasPrefix(x, "-") && x != "-":
		default:
			ops = append(ops, x)
		}
	}
	srcs := ops
	if target == "" && len(ops) >= 2 {
		target, srcs = ops[len(ops)-1], ops[:len(ops)-1]
	}
	if target != "" && dlCritical(target) {
		w.deny("overwrite-critical", w.cur+" onto "+shorten(target)+" can break the host", "back it up first and confirm")
		return
	}
	if w.cur == "mv" {
		for _, s := range srcs {
			if dlCritical(s) {
				w.deny("move-critical", "mv moves "+shorten(s)+" away", "back it up first and confirm")
				return
			}
		}
	}
}
