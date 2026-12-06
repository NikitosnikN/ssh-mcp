package policy

import "strings"

// checkMount allows listing: no arguments, -l, -t TYPE, -v, -h, -V.
func checkMount(args []string, sandbox bool) error {
	spec := gdSpec{Bool: []string{"--show-labels", "--help", "--version", "--verbose"},
		Val: []string{"--types"}, Short: "lvhV", ShortVal: "t"}
	_, pos, bad := spec.parse(args)
	if bad != "" {
		return gdBadFlag("mount", bad, "use mount, mount -l or mount -t TYPE to list; use findmnt for details")
	}
	if len(pos) > 0 {
		return vio("operand", "mount with a device or directory argument mounts a filesystem", "use mount with no arguments, or findmnt")
	}
	return nil
}

// checkFdisk: fdisk -l [DEV...] and -s are read-only.
func checkFdisk(args []string, sandbox bool) error {
	spec := gdSpec{Short: "lsVhx", ShortVal: "boCHS", ShortAtt: "u", Bool: []string{"--list", "--getsz", "--help", "--version"}}
	fl, pos, bad := spec.parse(args)
	if bad != "" {
		return gdBadFlag("fdisk", bad, "use fdisk -l [device]")
	}
	if !gdHas(fl, "-l", "--list", "-s", "--getsz", "-V", "-h", "--help", "--version") {
		return vio("require:-l", "fdisk without -l opens the interactive partition editor", "use fdisk -l [device]")
	}
	return gdDevices("fdisk", pos)
}

// checkSfdisk: only -l (list) and -d (dump to stdout) forms.
func checkSfdisk(args []string, sandbox bool) error {
	spec := gdSpec{Short: "lsdFJVh", Bool: []string{"--list", "--dump", "--list-free", "--json", "--show-size", "--version", "--help"},
		Val: []string{"--output"}, ShortVal: "u"}
	fl, pos, bad := spec.parse(args)
	if bad != "" {
		return gdBadFlag("sfdisk", bad, "use sfdisk -l or sfdisk -d DEVICE")
	}
	if !gdHas(fl, "-l", "--list", "-d", "--dump", "-s", "--show-size", "-F", "--list-free", "-J", "--json", "-V", "--version") {
		return vio("require:-l", "sfdisk without -l/-d reads a partition table from stdin and writes it", "use sfdisk -l or sfdisk -d DEVICE")
	}
	return gdDevices("sfdisk", pos)
}

// checkParted: parted -l, or parted [-s|-m|-j] DEV print [free|all|N].
func checkParted(args []string, sandbox bool) error {
	spec := gdSpec{Short: "lsmjhv", Bool: []string{"--list", "--script", "--machine", "--json", "--help", "--version"},
		Val: []string{"--align"}, ShortVal: "a"}
	fl, pos, bad := spec.parse(args)
	if bad != "" {
		return gdBadFlag("parted", bad, "use parted -l or parted -s DEVICE print")
	}
	if gdHas(fl, "-l", "--list") {
		return gdDevices("parted", pos) // extra operands are devices; commands are not run
	}
	if len(pos) == 0 {
		return vio("require:-l", "parted without a command opens an interactive editor", "use parted -l or parted -s DEVICE print")
	}
	if err := gdDevices("parted", pos[:1]); err != nil {
		return err
	}
	rest := pos[1:]
	if len(rest) == 0 {
		return vio("require:print", "parted DEVICE without a command is interactive", "use parted -s DEVICE print")
	}
	// Every command after the device must be print/p (with its read-only
	// arguments) or unit/u with a known unit.
	units := []string{"s", "B", "kB", "MB", "GB", "TB", "KiB", "MiB", "GiB", "TiB", "compact", "cyl", "chs", "%"}
	for i := 0; i < len(rest); i++ {
		switch w := rest[i]; {
		case w == "print" || w == "p" || w == "free" || w == "all" || w == "devices":
		case w == "unit" || w == "u":
			if i+1 >= len(rest) || !contains(units, rest[i+1]) {
				return vio("deny-sub:unit", "parted unit needs a known unit (s, MB, GiB, ...)", "use parted -s DEVICE unit GB print")
			}
			i++
		case w != "" && w[0] >= '0' && w[0] <= '9' && i > 0 && (rest[i-1] == "print" || rest[i-1] == "p"):
		default:
			return vio("deny-sub:"+gdShort(w), "parted "+gdShort(w)+" changes the partition table",
				"use parted -s DEVICE print")
		}
	}
	return nil
}

// checkMdadm: --detail, --examine, --query (and -D/-E/-Q), --scan, --brief.
func checkMdadm(args []string, sandbox bool) error {
	spec := gdSpec{Short: "DEQsbvV", Bool: []string{"--detail", "--examine", "--query", "--scan", "--brief",
		"--verbose", "--test", "--export", "--version", "--help", "--detail-platform", "--examine-bitmap", "--examine-badblocks"},
		Val: []string{"--config"}, ShortVal: "c"}
	fl, pos, bad := spec.parse(args)
	if bad != "" {
		return gdBadFlag("mdadm", bad, "use mdadm --detail /dev/mdN or mdadm --examine DEVICE")
	}
	if !gdHas(fl, "-D", "--detail", "-E", "--examine", "-Q", "--query", "--detail-platform", "--examine-bitmap", "--examine-badblocks", "-V", "--version") {
		return vio("require:--detail", "mdadm without --detail/--examine/--query can assemble, create or modify arrays",
			"use mdadm --detail /dev/mdN, --examine or --query")
	}
	return gdDevices("mdadm", pos)
}

// checkSmartctl allows information flags only. -s (set), -o (offline auto),
// -S (autosave), -t (self-test), -C (captive) and -X (abort) are absent from
// the spec and therefore denied.
func checkSmartctl(args []string, sandbox bool) error {
	spec := gdSpec{
		Bool: []string{"--all", "--xall", "--info", "--health", "--scan", "--scan-open", "--version", "--help",
			"--capabilities", "--attributes", "--identify", "--json"},
		Val:      []string{"--device", "--log", "--format", "--report", "--quietmode", "--badsum", "--firmwarebug", "--vendorattribute"},
		Short:    "aHixAcVhj",
		ShortVal: "dlnrfTqbFv",
	}
	fl, pos, bad := spec.parse(args)
	if bad != "" {
		return gdBadFlag("smartctl", bad, "use smartctl -a/-H/-i/-x/-A/-l/-c DEVICE or --scan")
	}
	for _, f := range fl {
		// scterc,R,W and scttempint,N,... are the setting forms of these logs.
		if (f.Name == "-l" || f.Name == "--log") && (strings.HasPrefix(f.Val, "scterc,") || strings.HasPrefix(f.Val, "scttempint,")) {
			return vio("deny-flag:-l "+f.Val, "smartctl -l "+gdShort(f.Val)+" changes device settings", "use smartctl -l scterc (without values) to read")
		}
	}
	return gdDevices("smartctl", pos)
}

// checkNvme allows read-only nvme-cli subcommands, and no writing flags.
func checkNvme(args []string, sandbox bool) error {
	ro := []string{"list", "smart-log", "id-ctrl", "id-ns", "error-log", "list-subsys", "list-ns", "list-ctrl",
		"fw-log", "version", "help", "show-regs", "get-feature", "sanitize-log", "self-test-log", "effects-log", "id-uuid", "ns-descs"}
	pos := positional(args, []string{"-o", "--output-format", "-n", "--namespace-id"}, 1)
	if len(pos) == 0 {
		return nil
	}
	if !contains(ro, pos[0]) {
		return vio("sub:"+gdShort(pos[0]), "nvme "+gdShort(pos[0])+" is not allowed in readonly (allowed: list, smart-log, id-ctrl, id-ns, error-log, list-subsys, ...)",
			"use mode standard for state-changing commands")
	}
	return nil
}

// checkHdparm: -I and -i only (identification).
func checkHdparm(args []string, sandbox bool) error {
	fl, pos, bad := (gdSpec{Short: "Ii"}).parse(args)
	if bad != "" {
		return gdBadFlag("hdparm", bad, "use hdparm -I DEVICE")
	}
	if len(fl) == 0 {
		return vio("require:-I", "hdparm without -I/-i reads or changes drive settings", "use hdparm -I DEVICE")
	}
	return gdDevices("hdparm", pos)
}

// checkTune2fs allows -l (list superblock) only.
func checkTune2fs(args []string, sandbox bool) error {
	fl, pos, bad := (gdSpec{Short: "l"}).parse(args)
	if bad != "" {
		return gdBadFlag("tune2fs", bad, "use tune2fs -l DEVICE")
	}
	if !gdHas(fl, "-l") {
		return vio("require:-l", "tune2fs without -l modifies the filesystem", "use tune2fs -l DEVICE")
	}
	return gdDevices("tune2fs", pos)
}

// checkDumpe2fs allows -h (header) and the other read-only printers.
func checkDumpe2fs(args []string, sandbox bool) error {
	_, pos, bad := (gdSpec{Short: "hxbgVf", ShortVal: "ijo"}).parse(args)
	if bad != "" {
		return gdBadFlag("dumpe2fs", bad, "use dumpe2fs -h DEVICE")
	}
	return gdDevices("dumpe2fs", pos)
}

// checkSwapon allows only the listing forms.
func checkSwapon(args []string, sandbox bool) error {
	spec := gdSpec{Short: "sVh", Bool: []string{"--show", "--summary", "--noheadings", "--raw", "--bytes", "--output-all", "--version", "--help"},
		Val: []string{"--output"}}
	fl, pos, bad := spec.parse(args)
	if bad != "" {
		return gdBadFlag("swapon", bad, "use swapon --show")
	}
	if len(pos) > 0 {
		return vio("operand", "swapon DEVICE enables swap", "use swapon --show")
	}
	if !gdHas(fl, "--show", "-s", "--summary", "-V", "-h", "--version", "--help") {
		return vio("require:--show", "swapon without --show enables swap devices", "use swapon --show")
	}
	return nil
}

// checkShowmount: showmount -e/--exports (and -a/-d listings) only.
func checkShowmount(args []string, sandbox bool) error {
	_, _, bad := (gdSpec{Short: "eadh", Bool: []string{"--exports", "--all", "--directories", "--no-headers", "--version", "--help"}}).parse(args)
	if bad != "" {
		return gdBadFlag("showmount", bad, "use showmount -e HOST")
	}
	return nil
}

// checkExportfs allows only listing (-v, no other operation).
func checkExportfs(args []string, sandbox bool) error {
	_, pos, bad := (gdSpec{Short: "vs"}).parse(args)
	if bad != "" {
		return gdBadFlag("exportfs", bad, "use exportfs -v")
	}
	if len(pos) > 0 {
		return vio("operand", "exportfs with arguments exports filesystems", "use exportfs -v")
	}
	return nil
}

// checkZpool: a numeric operand is a report interval (repeats forever), and
// -c runs scripts for each vdev.
func checkZpool(args []string, sandbox bool) error {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a != "" && strings.Trim(a, "0123456789") == "" {
			return vio("unbounded:interval", "zpool with an interval argument repeats forever", "drop the interval/count, or use timeout N zpool ...")
		}
		if matchFlag(a, "-c") {
			return vio("deny-flag:-c", "zpool -c runs external scripts", "drop -c")
		}
	}
	return nil
}
