package policy

import "testing"

func sspAllowCases(cmds ...string) []roCase {
	var out []roCase
	for _, c := range cmds {
		out = append(out, roCase{cmd: c, want: Allow})
	}
	return out
}

func TestSystemAllow(t *testing.T) {
	runRO(t, sspAllowCases(
		"uname -a", "uname -r", "hostname", "hostname -f", "uptime -p", "whoami", "id", "id -u root",
		"groups", "w", "who -a", "last -n 5", "lastb -n 5", "lastlog", "faillog -a", "users", "nproc",
		"lsb_release -a", "ps aux", "ps -ef --forest", "pgrep -a nginx", "pidof sshd", "pstree -p",
		"free -m", "free -h -s 2 -c 3", "vmstat", "vmstat 1 5", "vmstat -s", "iostat -x 1 3", "iostat -xz",
		"mpstat -P ALL 1 3", "pidstat -u 1 3", "sar -u 1 3", "sar -r", "top -b -n 1", "top -bn1",
		"top -b -n1 -o %MEM", "dmesg", "dmesg -T", "dmesg -l err,warn", "timeout 5 dmesg -w", "dmesg --level=err",
		"sysctl -a", "sysctl vm.swappiness", "sysctl -n net.ipv4.ip_forward", "sysctl -a | grep tcp",
		"sysctl kernel.hostname net.core.somaxconn", "sudo -n sysctl -a",
		"lscpu", "lsmem", "lspci -v", "lsusb", "lsmod", "lsof -i :80", "lsof -p 1", "lsns",
		"lslocks", "ipcs -a", "sensors", "dmidecode -t memory", "numactl -H", "numactl --show",
		"ulimit -a", "ulimit -n", "getent passwd root", "getent hosts example.com", "env", "printenv",
		"printenv HOME", "locale", "sudo -n dmidecode -t bios", "sudo -n dmesg", "ps aux | grep nginx | head",
		"modinfo ext4", "systemd-detect-virt", "hostid",
	), false)
}

func TestSystemDeny(t *testing.T) {
	runRO(t, []roCase{
		{"dmesg -c", Deny, "dmesg"},
		{"dmesg -C", Deny, "dmesg"},
		{"dmesg --clear", Deny, "dmesg"},
		{"dmesg -D", Deny, "dmesg"},
		{"dmesg -E", Deny, "dmesg"},
		{"dmesg -n 1", Deny, "dmesg"},
		{"dmesg -TC", Deny, "dmesg"},
		{"dmesg --console-level=1", Deny, "dmesg"},
		{"dmesg -w", Deny, "dmesg"},
		{"dmesg --follow", Deny, "dmesg"},
		{"top", Deny, "top"},
		{"top -n 1", Deny, "top"},
		{"top -b", Deny, "top"},
		{"top -b -n 100", Deny, "top"},
		{"hostname newname", Deny, "hostname"},
		{"hostname -F /etc/hostname", Deny, "hostname"},
		{"ulimit -n 100000", Deny, "ulimit"},
		{"numactl ls", Deny, "numactl"},
		{"numactl --membind=0 cat x", Deny, "numactl"},
		{"numactl", Deny, "numactl"},
		{"vmstat 1", Deny, "vmstat"},
		{"iostat 2", Deny, "iostat"},
		{"vmstat 1 1000", Deny, "vmstat"},
		{"sar -u 1", Deny, "sar"},
		{"sar -o out 1 3", Deny, "sar"},
		{"free -s 1", Deny, "free"},
		{"lastlog -C -u bob", Deny, "lastlog"},
		{"faillog -r", Deny, "faillog"},
		{"lsof -r 2", Deny, "lsof"},
		{"sensors -s", Deny, "sensors"},
		{"getent shadow root", Deny, "getent"},
		{"kill 1", Deny, "not-allowlisted"},
		{"kill -9 1234", Deny, "not-allowlisted"},
		{"pkill nginx", Deny, "not-allowlisted"},
		{"killall nginx", Deny, "not-allowlisted"},
		{"renice 10 -p 1", Deny, "not-allowlisted"},
		{"watch free", Deny, "background"},
		{"watch -n 1 ps", Deny, "background"},
		{"sysctl -w vm.swappiness=1", Deny, "sysctl"},
		{"sysctl vm.swappiness=1", Deny, "sysctl"},
		{"sysctl -n vm.swappiness=1", Deny, "sysctl"},
		{"sysctl -p", Deny, "sysctl"},
		{"sysctl -p /etc/sysctl.conf", Deny, "sysctl"},
		{"sysctl --system", Deny, "sysctl"},
		{"sysctl --load=/etc/sysctl.conf", Deny, "sysctl"},
		{"sysctl --write vm.swappiness=1", Deny, "sysctl"},
		{"sysctl $x", Deny, "dynamic-arg"},
		{"dmidecode --dump-file out.bin", Deny, "dump-file"},
		{"timeout 5 dmesg -c", Deny, "dmesg"},
		{"sudo -n dmesg -C", Deny, "dmesg"},
	}, false)
}

func TestSystemSandbox(t *testing.T) {
	runRO(t, []roCase{
		{"dmidecode --dump-file out.bin", Allow, ""},
		{"sar -o out 1 3", Allow, ""},
		{"dmesg -C", Deny, "dmesg"},
		{"top", Deny, "top"},
		{"kill 1", Deny, "not-allowlisted"},
		{"hostname newname", Deny, "hostname"},
	}, true)
}

func TestSystemUnbounded(t *testing.T) {
	runRO(t, sspAllowCases(
		"timeout 10 dmesg -w", "timeout 10 dmesg --follow", "timeout 5 lsof -r 1",
	), false)
}
