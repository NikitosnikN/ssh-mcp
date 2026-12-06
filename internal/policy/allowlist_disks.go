package policy

// disksRules is the "disks" category: disks, RAID, LVM and filesystems.
// Tools that can change anything are checked against an explicit flag spec
// (see checks_disks.go) rather than a deny list.
var disksRules = category("disks",
	Rule{Names: []string{"mount"}, Check: checkMount},
	Rule{Names: []string{"findmnt"}, DenyUnbounded: []string{"-p", "--poll*"}},
	Rule{Names: []string{"blkid"}, DenyFlags: []string{"-g", "--garbage-collect", "-w", "--write-cache*", "-c", "--cache-file*"}},
	plain("lsblk", "lvs", "vgs", "pvs", "lvdisplay", "vgdisplay", "pvdisplay",
		"xfs_info", "quota", "repquota", "lvmdiskscan"),
	Rule{Names: []string{"fdisk"}, Check: checkFdisk},
	Rule{Names: []string{"sfdisk"}, Check: checkSfdisk},
	Rule{Names: []string{"parted"}, Check: checkParted},
	Rule{Names: []string{"mdadm"}, Check: checkMdadm},
	Rule{Names: []string{"smartctl"}, Check: checkSmartctl},
	Rule{Names: []string{"nvme"}, Check: checkNvme},
	Rule{Names: []string{"hdparm"}, Check: checkHdparm},
	Rule{Names: []string{"tune2fs"}, Check: checkTune2fs},
	Rule{Names: []string{"dumpe2fs"}, Check: checkDumpe2fs},
	Rule{Names: []string{"swapon"}, Check: checkSwapon},
	Rule{Names: []string{"showmount"}, Check: checkShowmount},
	Rule{Names: []string{"exportfs"}, Check: checkExportfs},
	Rule{Names: []string{"zpool"}, Sub: []string{"status", "list", "iostat", "history", "get", "version"},
		Check: checkZpool},
	Rule{Names: []string{"zfs"}, Sub: []string{"list", "get", "version"}},
	// device stats -z resets the error counters.
	Rule{Names: []string{"btrfs"}, DenyFlags: []string{"-z", "--reset"}, ValFlags: []string{"--format"},
		Sub: []string{"filesystem show", "filesystem df", "filesystem usage", "subvolume list",
			"subvolume show", "subvolume get-default", "fi show", "fi df", "fi usage", "sub list", "sub show",
			"dev stats", "dev usage", "device stats", "device usage", "qgroup show",
			"scrub status", "balance status", "replace status", "property get",
			"inspect-internal dump-super", "version"}},
)
