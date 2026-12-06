package policy

import (
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// dlConfirm lists commands that need confirmation in standard mode; the
// second field is a substring of the rule id.
var dlConfirm = []struct{ cmd, rule string }{
	// rm
	{"rm -rf /", "standard:rm:recursive-top-level"},
	{"rm -rf /*", "rm:recursive-top-level"},
	{"rm -fr /etc", "rm:recursive-top-level"},
	{"rm -r /var/lib", "rm:recursive-top-level"},
	{"rm -rf /home/x", "rm:recursive-top-level"},
	{"rm -R /usr", "rm:recursive-top-level"},
	{"rm --recursive --force /opt", "rm:recursive-top-level"},
	{"rm -rf ~", "rm:recursive-top-level"},
	{"rm -rf ~/", "rm:recursive-top-level"},
	{"rm -rf ~/.[!.]*", "rm:recursive-top-level"},
	{"rm -rf $HOME", "rm:recursive-top-level"},
	{`rm -rf "$HOME"`, "rm:recursive-top-level"},
	{"rm -rf ${HOME}/", "rm:recursive-top-level"},
	{"rm -rf .", "rm:recursive-top-level"},
	{"rm -rf ..", "rm:recursive-top-level"},
	{"rm -rf ../..", "rm:recursive-top-level"},
	{"rm -rf *", "rm:recursive-top-level"},
	{"rm -rf ./*", "rm:recursive-top-level"},
	{"rm -rf .*", "rm:recursive-top-level"},
	{"rm -rf /var/*", "rm:recursive-top-level"},
	{"rm -rf /tmp/build-*", "rm:recursive-top-level"},
	{"rm -rf /var/www/$SITE", "rm:recursive-top-level"},
	{"rm -rf /*/x", "rm:recursive-top-level"},
	{"rm -rf /var/*/cache", "rm:recursive-top-level"},
	{"rm -rf /home/*", "rm:recursive-top-level"},
	{"rm -rf /var/$X", "rm:recursive-top-level"},
	{"rm -rf $DIR", "rm:recursive-top-level"},
	{"rm -rf $(pwd)", "rm:recursive-top-level"},
	{"rm -rf -- /etc", "rm:recursive-top-level"},
	{"rm -rf /tmp/ok /etc", "rm:recursive-top-level"},
	{"rm -rf /etc/../etc", "rm:recursive-top-level"},
	{"rm -rf //", "rm:recursive-top-level"},
	{"rm --no-preserve-root -rf /tmp/x", "rm:no-preserve-root"},
	{"rm /etc/passwd", "rm:critical-file"},
	{"rm -f /etc/sudoers", "rm:critical-file"},
	// disks
	{"mkfs.ext4 /dev/sdb1", "mkfs.ext4:mkfs"},
	{"mkfs -t ext4 /dev/sdb", "mkfs:mkfs"},
	{"mke2fs /dev/sdb1", "mke2fs:mkfs"},
	{"dd if=/dev/zero of=/dev/sda bs=1M", "dd:of-device"},
	{"dd of=/dev/nvme0n1", "dd:of-device"},
	{"dd if=x of=$DISK", "dd:of-dynamic"},
	{"wipefs -a /dev/sdb", "wipefs"},
	{"shred -n 3 /dev/sdb", "shred"},
	{"shred -u secret.txt", "shred"},
	{"blkdiscard /dev/sdb", "blkdiscard"},
	{"fdisk /dev/sda", "fdisk:partition"},
	{"sfdisk /dev/sda < layout", "sfdisk:partition"},
	{"parted /dev/sda mklabel gpt", "parted:partition"},
	{"parted -s /dev/sda mkpart primary 0% 100%", "parted:partition"},
	{"parted /dev/sda", "parted:partition"},
	{"gdisk /dev/sda", "gdisk:partition"},
	{"sgdisk -Z /dev/sda", "sgdisk:partition"},
	{"mdadm --stop /dev/md0", "mdadm:array"},
	{"mdadm --create /dev/md0 --level=1 --raid-devices=2 /dev/sda /dev/sdb", "mdadm:array"},
	{"mdadm /dev/md0 --fail /dev/sda", "mdadm:array"},
	{"mdadm --zero-superblock /dev/sdb", "mdadm:array"},
	{"mdadm /dev/md0 --remove /dev/sdb", "mdadm:array"},
	{"pvremove /dev/sdb", "pvremove"},
	{"vgremove vg0", "vgremove"},
	{"lvremove -f /dev/vg0/data", "lvremove"},
	{"zpool destroy tank", "zpool:destroy"},
	{"zfs destroy tank/data", "zfs:destroy"},
	{"zfs destroy -r tank/data", "zfs:destroy"},
	{"cryptsetup luksFormat /dev/sdb", "cryptsetup:luks"},
	// power
	{"shutdown -h now", "shutdown:power"},
	{"reboot", "reboot:power"},
	{"poweroff", "poweroff:power"},
	{"halt", "halt:power"},
	{"init 0", "init:runlevel"},
	{"init 6", "init:runlevel"},
	{"systemctl reboot", "systemctl:power"},
	{"systemctl poweroff", "systemctl:power"},
	{"systemctl halt", "systemctl:power"},
	{"systemctl kexec", "systemctl:power"},
	{"systemctl isolate rescue.target", "systemctl:isolate"},
	// lockout
	{"systemctl stop sshd", "systemctl:lockout"},
	{"systemctl stop ssh.service", "systemctl:lockout"},
	{"systemctl stop ssh.socket", "systemctl:lockout"},
	{"systemctl disable sshd", "systemctl:lockout"},
	{"systemctl mask ssh", "systemctl:lockout"},
	{"systemctl kill sshd", "systemctl:lockout"},
	{"systemctl --now disable sshd", "systemctl:lockout"},
	{"systemctl stop networking", "systemctl:lockout"},
	{"systemctl stop NetworkManager", "systemctl:lockout"},
	{"systemctl stop systemd-networkd", "systemctl:lockout"},
	{"systemctl stop network-online.target", "systemctl:lockout"},
	{"systemctl stop nginx sshd", "systemctl:lockout"},
	{"service sshd stop", "service:lockout"},
	{"service ssh stop", "service:lockout"},
	{"service networking stop", "service:lockout"},
	// firewall
	{"iptables -F", "iptables:flush"},
	{"iptables --flush", "iptables:flush"},
	{"ip6tables -F INPUT", "ip6tables:flush"},
	{"iptables -t nat -F", "iptables:flush"},
	{"iptables -X", "iptables:flush"},
	{"iptables -P INPUT DROP", "iptables:policy-drop"},
	{"iptables -P FORWARD REJECT", "iptables:policy-drop"},
	{"nft flush ruleset", "nft:flush-ruleset"},
	{"ufw disable", "ufw:disable"},
	{"ufw reset", "ufw:reset"},
	{"ufw default deny incoming", "ufw:default-deny"},
	{"firewall-cmd --panic-on", "firewall-cmd:panic-on"},
	// permissions
	{"chmod -R 777 /", "chmod:recursive-top-level"},
	{"chmod -R 755 /etc", "chmod:recursive-top-level"},
	{"chown -R www:www /usr", "chown:recursive-top-level"},
	{"chown -R root /var", "chown:recursive-top-level"},
	{"chgrp -R users /home", "chgrp:recursive-top-level"},
	{"chown -R app:app /boot", "chown:recursive-top-level"},
	{"chmod --recursive 600 /root", "chmod:recursive-top-level"},
	{"chown -R app $TARGET", "chown:recursive-top-level"},
	{"chmod -R a-x /*", "chmod:recursive-top-level"},
	{"chmod -R -x /etc", "chmod:recursive-top-level"},
	// accounts
	{"userdel bob", "userdel:account"},
	{"deluser bob", "deluser:account"},
	{"passwd", "passwd:passwd"},
	{"passwd bob", "passwd:passwd"},
	{"usermod -L bob", "usermod:lock"},
	{"usermod -e 1 bob", "usermod:lock"},
	{"crontab -r", "crontab:remove"},
	// containers
	{"docker system prune", "docker:prune"},
	{"docker system prune -af --volumes", "docker:prune"},
	{"docker volume prune -f", "docker:prune"},
	{"docker volume rm data", "docker:volume-rm"},
	{"podman system prune -a", "podman:prune"},
	{"docker rm -f $(docker ps -aq)", "docker:bulk"},
	{"docker rm -f `docker ps -aq`", "docker:bulk"},
	{"docker kill $(docker ps -q)", "docker:bulk"},
	{"docker stop $(docker ps -q)", "docker:bulk"},
	{"docker rmi -f $(docker images -q)", "docker:bulk"},
	{"docker compose down -v", "docker:compose-down-volumes"},
	// kubernetes
	{"kubectl delete pods --all", "kubectl:delete-all"},
	{"kubectl delete pod -A", "kubectl:delete-all"},
	{"kubectl delete deploy x --all-namespaces", "kubectl:delete-all"},
	{"kubectl delete namespace prod", "kubectl:delete-namespace"},
	{"kubectl delete ns prod", "kubectl:delete-ns"},
	{"kubectl -n x delete pvc data", "kubectl:delete-pvc"},
	{"kubectl delete pv data", "kubectl:delete-pv"},
	{"kubectl delete node n1", "kubectl:delete-node"},
	{"kubectl delete ns/prod", "kubectl:delete-ns"},
	{"kubectl drain n1 --ignore-daemonsets", "kubectl:drain"},
	// git
	{"git push --force", "git:force-push"},
	{"git push -f origin main", "git:force-push"},
	{"git push origin main --force", "git:force-push"},
	{"git push origin +main", "git:force-push"},
	{"git -C /srv/app push -f", "git:force-push"},
	{"git reset --hard", "git:reset-hard"},
	{"git reset --hard HEAD~3", "git:reset-hard"},
	{"git clean -fdx", "git:clean"},
	{"git clean -fd", "git:clean"},
	{"git clean -f", "git:clean"},
	// overwrites
	{"truncate -s 0 /var/log/syslog", "truncate:system-file"},
	{"truncate -s0 /etc/hosts", "truncate:system-file"},
	{"echo x > /etc/hosts", "redirect:redirect"},
	{"cat a > /etc/nginx/nginx.conf", "redirect:redirect"},
	{": > /etc/fstab", "redirect:redirect"},
	{"echo x > /boot/grub/grub.cfg", "redirect:redirect"},
	{"echo x >| /usr/local/bin/tool", "redirect:redirect"},
	{"echo x &> /etc/motd", "redirect:redirect"},
	{"echo b > /proc/sysrq-trigger", "redirect:redirect"},
	{"echo b >> /proc/sysrq-trigger", "redirect:redirect"},
	{"cat img > /dev/sda", "redirect:redirect"},
	{"echo x | tee /etc/hosts", "tee:truncate"},
	{"mv x /etc/passwd", "mv:overwrite-critical"},
	{"cp x /etc/sudoers", "cp:overwrite-critical"},
	{"mv x /boot/vmlinuz", "mv:overwrite-critical"},
	{"cp -t /boot a b", "cp:overwrite-critical"},
	{"mv /etc/passwd /tmp/p", "mv:move-critical"},
	// kernel and processes
	{"sysctl -w kernel.panic=1", "sysctl:kernel"},
	{"sysctl kernel.sysrq=1", "sysctl:kernel"},
	{"kill -9 1", "kill:init"},
	{"kill 1", "kill:init"},
	{"kill -9 -1", "kill:init"},
	{"kill -s KILL 1", "kill:init"},
	{"killall5", "killall5"},
}

// dlConfirmWrapped is a set of commands wrapped in every supported way.
var dlWrap = []string{
	"sudo %s", "sudo -n %s", "sudo -u root %s", "env A=1 %s", "env -i %s", "timeout 5 %s", "nice -n 5 %s",
	"ionice -c3 %s", "nohup %s", "stdbuf -oL %s", "command %s", "exec %s", "xargs %s", "xargs -n1 %s",
	"bash -c '%s'", "sh -c '%s'", "bash -lc '%s'", "echo $(%s)", "echo `%s`", "(%s)", "{ %s; }",
	"ls && %s", "ls || %s", "ls; %s", "ls | %s", "%s | cat", "if true; then %s; fi", "for i in 1; do %s; done",
	"%s &", "! %s", "time %s", "sudo bash -c '%s'", "sudo env X=1 timeout 9 %s", "bash -c \"ls; %s\"",
	"/usr/bin/sudo /bin/%s",
}

func TestDenylistConfirm(t *testing.T) {
	c := newChecker(t)
	for _, tc := range dlConfirm {
		d := c.Check(tc.cmd, Options{Mode: core.ModeStandard})
		if d.Verdict != Confirm {
			t.Errorf("%q: got %v (%s), want confirm", tc.cmd, d.Verdict, d.Rule)
			continue
		}
		if !strings.Contains(d.Rule, tc.rule) || !strings.HasPrefix(d.Rule, "standard:") {
			t.Errorf("%q: rule %q, want it to contain %q", tc.cmd, d.Rule, tc.rule)
		}
		if d.Reason == "" || d.Cmd == "" || d.Suggestion == "" {
			t.Errorf("%q: incomplete decision %+v", tc.cmd, d)
		}
		if !strings.HasPrefix(d.String(), "confirm: ") {
			t.Errorf("%q: String() = %q", tc.cmd, d.String())
		}
	}
}

func TestDenylistWrappers(t *testing.T) {
	c := newChecker(t)
	for _, base := range []string{"rm -rf /etc", "reboot", "systemctl stop sshd", "docker system prune -a", "iptables -F", "git reset --hard"} {
		for _, w := range dlWrap {
			if strings.HasPrefix(w, "/usr/bin/sudo") && base != "reboot" {
				continue
			}
			cmd := strings.Replace(w, "%s", base, 1)
			if d := c.Check(cmd, Options{Mode: core.ModeStandard}); d.Verdict != Confirm {
				t.Errorf("%q: got %v (%s), want confirm", cmd, d.Verdict, d.Rule)
			}
		}
	}
}

func TestDenylistAllow(t *testing.T) {
	c := newChecker(t)
	for _, cmd := range []string{
		"rm file", "rm -f file", "rm -rf build", "rm -rf build/", "rm -rf ./build", "rm -rf ./node_modules",
		"rm -r /var/tmp/a/b", "rm -rf /var/tmp/x/y", "rm -rf /tmp/x", "rm -rf /var/log/*", "rm -rf /var/lib/app/*", "rm -rf /var/www/site/cache",
		"rm -rf /home/x/project/dist", "rm -rf ~/project/dist", "rm -rf $HOME/.cache/foo", "rm -rf a/b/c", "rm -rf build/*",
		"rm -rf ./dist/*", "rm -rf *.o", "rm -rf --one-file-system /srv/a/b/c", "rm /etc/hosts", "rm /var/log/app.log",
		"rm -rf $BUILD_DIR/out/x/y", "rm -rf /opt/app/releases/old",
		"chmod -R 755 /srv/app/public", "chmod 600 /etc", "chown -R app:app /srv/app", "chmod -R u+w ./dir",
		"chown root:root /etc/foo", "chmod 644 /etc/hosts", "chown -R app /var/www/site",
		"systemctl restart nginx", "systemctl stop nginx", "systemctl restart sshd", "systemctl reload sshd",
		"systemctl status sshd", "systemctl start sshd", "systemctl enable sshd", "systemctl disable nginx",
		"systemctl daemon-reload", "systemctl is-active ssh", "service nginx stop", "service ssh restart", "service sshd status",
		"docker rm abc", "docker rm -f abc", "docker ps -a", "docker stop web", "docker system df", "docker image prune",
		"docker container prune", "docker network prune", "docker volume ls", "docker volume create x", "docker run --rm alpine ls",
		"docker rm $(docker ps -aq -f status=exited)", "docker compose down", "docker compose up -d", "podman ps",
		"git push", "git push origin main", "git push --force-with-lease", "git push -u origin feature", "git push --tags",
		"git reset --soft HEAD~1", "git reset HEAD file", "git clean -n", "git clean -nfd", "git status", "git pull --ff-only",
		"git commit -m 'fix -f'", "git log --oneline",
		"iptables -L", "iptables -L -n -v", "iptables -S", "iptables -A INPUT -p tcp --dport 22 -j ACCEPT", "iptables -P INPUT ACCEPT",
		"iptables -D INPUT 3", "nft list ruleset", "ufw status", "ufw allow 22", "ufw enable", "ufw default allow incoming",
		"firewall-cmd --list-all", "firewall-cmd --panic-off",
		"dd if=/dev/zero of=/tmp/f", "dd if=/dev/sda of=disk.img bs=1M", "dd if=x of=/dev/null", "dd if=a of=out.bin",
		"mkdir /tmp/x", "fdisk -l", "fdisk -l /dev/sda", "sfdisk -l", "sfdisk --dump /dev/sda", "parted -l", "parted /dev/sda print",
		"parted -s /dev/sda unit s print free", "sgdisk -p /dev/sda", "gdisk -l /dev/sda", "lsblk", "wipefs /dev/sda",
		"mdadm --detail /dev/md0", "mdadm --examine /dev/sda", "zpool status", "zfs list", "zfs snapshot tank/a@b",
		"vgs", "lvs", "pvs", "lvcreate -L 1G vg0", "cryptsetup status x", "shutdown -c",
		"init 3", "init", "reboot --help",
		"useradd bob", "usermod -aG docker bob",
		"crontab -l", "crontab -e", "crontab file",
		"kubectl get pods", "kubectl delete pod web-1", "kubectl delete -f x.yaml", "kubectl delete deploy web", "kubectl delete job x",
		"kubectl -n prod delete pod a b", "kubectl apply -f x", "kubectl rollout restart deploy/x", "kubectl cordon n1", "oc get pods",
		"truncate -s 0 /tmp/x", "truncate -s 0 app.log", "truncate -s 1G /var/log/big", "truncate -s 100M /etc/x", "truncate -s +1M /etc/x",
		"echo x > /tmp/f", "echo x >> /etc/hosts", "echo x > /var/log/a", "echo x > out.txt", "echo x > /dev/null", "echo x 2>&1",
		"ls > /dev/stderr", "echo x > /home/u/file", "echo x > /opt/app/conf", "cat /etc/hosts > /tmp/h", "echo x | tee -a /etc/hosts",
		"echo x | tee /tmp/f", "echo x | tee out", "echo 1 > /proc/sys/net/ipv4/ip_forward", "cat < /etc/hosts",
		"cp x /etc/hosts", "cp a b", "mv a b", "mv x /etc/nginx/nginx.conf", "cp /etc/passwd /tmp/p", "cp -r /boot /tmp/b",
		"cp x /bootstrap", "mv x /etc/passwd.bak",
		"sysctl -w net.ipv4.ip_forward=1", "sysctl -a", "sysctl kernel.hostname", "sysctl -n kernel.ostype", "sysctl vm.swappiness=10",
		"kill 123", "kill -9 1234", "kill -HUP 1000", "kill -l", "kill -s TERM 21", "kill 11", "pkill nginx", "killall -9 -u root", "pkill -9 -u root",
		"ls -la", "echo rm -rf /", "echo 'reboot'", "grep reboot /var/log/syslog", "man shutdown", "which reboot",
		"echo $(date)", "bash -c 'ls -l'", "bash script.sh", "sh -c 'echo hi'", "bash -c 'rm -rf build'", "bash -c \"$CMD\"",
		"find . -name x", "cat /var/log/syslog | grep x", "ls /; ls /etc", "rm", "rm -rf", "$CMD -rf /", "echo hi # rm -rf /",
		"sudo", "sudo -n ls", "env", "xargs", "timeout", "command -v reboot", "type reboot",
	} {
		d := c.Check(cmd, Options{Mode: core.ModeStandard})
		if d.Verdict != Allow {
			t.Errorf("%q: got %v (%s: %s), want allow", cmd, d.Verdict, d.Rule, d.Reason)
		}
	}
}

func TestDenylistModes(t *testing.T) {
	c := newChecker(t)
	cases := []struct {
		mode string
		cmd  string
		want Verdict
	}{
		{core.ModeFull, "rm -rf /", Allow},
		{core.ModeFull, "reboot", Allow},
		{core.ModeFull, "echo b > /proc/sysrq-trigger", Allow},
		{core.ModeReadonly, "rm -rf /", Deny},
		{core.ModeReadonly, "reboot", Deny},
		{core.ModeReadonly, "mkfs.ext4 /dev/sdb", Deny},
		{core.ModeReadonly, "systemctl stop sshd", Deny},
		{core.ModeReadonly, "echo b > /proc/sysrq-trigger", Deny},
		{"bogus", "reboot", Deny},
		{"", "reboot", Confirm},
		{core.ModeStandard, "reboot", Confirm},
		// sensitive paths win over the denylist
		{core.ModeStandard, "rm -rf /etc/shadow", Deny},
		{core.ModeStandard, "cat /etc/shadow; reboot", Deny},
		{core.ModeStandard, "reboot; cat /etc/shadow", Deny},
		{core.ModeStandard, "cp x /etc/shadow", Deny},
		{core.ModeStandard, "rm -rf ~/*", Deny}, // the glob may hit ~/.ssh/id_*
		{core.ModeStandard, "cat /root/.ssh/id_rsa && rm -rf /", Deny},
		// unparsable commands are left to the remote shell
		{core.ModeStandard, "rm -rf / 'x", Allow},
	}
	for _, tc := range cases {
		d := c.Check(tc.cmd, Options{Mode: tc.mode})
		if d.Verdict != tc.want {
			t.Errorf("[%s] %q: got %v (%s: %s), want %v", tc.mode, tc.cmd, d.Verdict, d.Rule, d.Reason, tc.want)
		}
	}
}

func TestDenylistFirstHitWins(t *testing.T) {
	c := newChecker(t)
	d := c.Check("ls && rm -rf /etc && reboot", Options{Mode: core.ModeStandard})
	if d.Verdict != Confirm || d.Cmd != "rm" || d.Rule != "standard:rm:recursive-top-level" {
		t.Fatalf("got %+v", d)
	}
	d = c.Check("bash -c 'echo a; mkfs.ext4 /dev/sdb'", Options{Mode: core.ModeStandard})
	if d.Cmd != "mkfs.ext4" {
		t.Fatalf("got %+v", d)
	}
}

func TestDenylistDepthLimits(t *testing.T) {
	c := newChecker(t)
	// eval nests one parse level per word; the walker must stop at its limit
	deep := strings.Repeat("eval ", 40) + "reboot"
	if d := c.Check(deep, Options{Mode: core.ModeStandard}); d.Verdict != Allow {
		t.Errorf("too deep nesting should not be followed: %+v", d)
	}
	if d := c.Check("eval eval reboot", Options{Mode: core.ModeStandard}); d.Verdict != Confirm {
		t.Errorf("shallow eval nesting: %+v", d)
	}
}

func FuzzDenylist(f *testing.F) {
	for _, s := range []string{
		"rm -rf /", "rm -rf ~/*", "bash -c 'reboot'", "sudo env A=1 timeout 5 xargs rm -rf /etc", "echo b > /proc/sysrq-trigger",
		"docker rm -f $(docker ps -aq)", "chmod -R 777 /", "git push -f", "kubectl delete ns x", "systemctl stop sshd",
		"dd of=/dev/sda", "eval 'rm -rf /'", "su -c 'reboot'", "bash -c", "xargs -I", "sudo -u", "kill", "iptables -P", "truncate -s",
		"$HOME", "rm -rf ${HOME:-/}", "rm -rf \"$HOME\"/x", "parted", "sgdisk -", "ufw default",
	} {
		f.Add(s)
	}
	c := newChecker(f)
	f.Fuzz(func(t *testing.T, cmd string) {
		d := c.Check(cmd, Options{Mode: core.ModeStandard})
		if d.Verdict == Confirm && (d.Reason == "" || d.Rule == "" || d.Suggestion == "") {
			t.Fatalf("incomplete confirm for %q: %+v", cmd, d)
		}
	})
}
