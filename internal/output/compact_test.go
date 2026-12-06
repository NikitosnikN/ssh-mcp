package output

import (
	"strings"
	"testing"
)

func TestCompact(t *testing.T) {
	psIn := `USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.1 168000 11000 ?        Ss   Nov01   0:12 /sbin/init splash
www-data    2200  0.5  0.2 120000 22000 ?        S    Nov01   1:00 nginx: worker process /etc/nginx/nginx.conf -g daemon on; master_process on; --long-argument=` + strings.Repeat("x", 80) + `
`
	sysIn := `● nginx.service - A high performance web server
     Loaded: loaded (/lib/systemd/system/nginx.service; enabled; preset: enabled)
     Active: active (running) since Mon 2026-12-01 10:00:00 UTC; 5 days ago
       Docs: man:nginx(8)
   Main PID: 1001 (nginx)
      Tasks: 5 (limit: 4600)
     Memory: 12.3M
        CPU: 1.2s
     CGroup: /system.slice/nginx.service
             ├─1001 "nginx: master process"
             └─2200 "nginx: worker process"

Dec 06 10:00:01 host nginx[1001]: line 1
Dec 06 10:00:02 host nginx[1001]: line 2
Dec 06 10:00:03 host nginx[1001]: line 3
Dec 06 10:00:04 host nginx[1001]: line 4
Dec 06 10:00:05 host nginx[1001]: line 5
Dec 06 10:00:06 host nginx[1001]: line 6
Dec 06 10:00:07 host nginx[1001]: line 7
`
	tests := []struct {
		name, cmd, in string
		file          string // use testdata sample instead of in
		want          string // "" with ok=false
		ok            bool
	}{
		{"ss tlnp", "ss -tlnp", "", "ss_tlnp", "" +
			"local process\n0.0.0.0:80 nginx×4\n0.0.0.0:22 sshd\n127.0.0.53%lo:53 systemd-resolve\n[::]:80 nginx×2", true},
		{"ss tulpn netid", "sudo ss -tulpn", "", "ss_tulpn", "" +
			"proto local process\nudp 127.0.0.54:53 systemd-resolve\ntcp 0.0.0.0:443 nginx×2", true},
		{"ss not listening", "ss -tn", "", "ss_tlnp", "", false},
		{"ss garbage", "ss -tlnp", "hello\nworld\n", "", "", false},
		{"docker ps", "docker ps", "", "docker_ps", "" +
			"name status image\nweb Up 2 days nginx:1.25\ndb Up 3 weeks (healthy) postgres:16\ncache Restarting (1) 5 sec redis:7-alpine", true},
		{"docker ps format", "docker ps --format '{{.Names}}'", "", "docker_ps", "", false},
		{"docker ps -q", "docker ps -q", "abc\n", "", "", false},
		{"docker images", "docker images", "", "docker_ps", "", false},
		{"docker ps garbage", "docker ps", "Cannot connect to the Docker daemon\n", "", "", false},
		{"df", "df -h", "", "df_h", "" +
			"Filesystem      Size  Used Avail Use% Mounted on\n/dev/md2        1.8T   12G  1.7T   1% /\n/dev/md1        494M  100M  369M  22% /boot", true},
		{"df path", "df -h /", "Filesystem      Size  Used Avail Use% Mounted on\n/dev/md2        1.8T   12G  1.7T   1% /\n", "", "", false},
		{"df -a", "df -a", "", "df_h", "", false},
		{"systemctl", "systemctl status nginx", sysIn, "", "" +
			"nginx.service - A high performance web server\nActive: active (running) since Mon 2026-12-01 10:00:00 UTC; 5 days ago\n" +
			"Main PID: 1001 (nginx)\nMemory: 12.3M\nCPU: 1.2s\n" +
			"Dec 06 10:00:03 host nginx[1001]: line 3\nDec 06 10:00:04 host nginx[1001]: line 4\nDec 06 10:00:05 host nginx[1001]: line 5\n" +
			"Dec 06 10:00:06 host nginx[1001]: line 6\nDec 06 10:00:07 host nginx[1001]: line 7", true},
		{"systemctl other", "systemctl list-units", sysIn, "", "", false},
		{"systemctl no active", "systemctl status x", "Unit x.service could not be found.\n", "", "", false},
		{"ps aux", "ps aux", psIn, "", "" +
			"USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\n" +
			"root 1 0.0 0.1 168000 11000 ? Ss Nov01 0:12 /sbin/init splash\n" +
			"www-data 2200 0.5 0.2 120000 22000 ? S Nov01 1:00 nginx: worker process /etc/nginx/nginx.conf -g daemon on; m…", true},
		{"ps other", "ps -p 1 -o comm=", "init\n", "", "", false},
		{"pipeline", "ss -tlnp | grep 80", "", "ss_tlnp", "", false},
		{"unknown", "ls -la", "a\nb\n", "", "", false},
		{"empty cmd", "", "x", "", "", false},
		{"sudo env path", "sudo -n /usr/bin/ss -tlnp", "", "ss_tlnp", "" +
			"local process\n0.0.0.0:80 nginx×4\n0.0.0.0:22 sshd\n127.0.0.53%lo:53 systemd-resolve\n[::]:80 nginx×2", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := []byte(tt.in)
			if tt.file != "" {
				in = readSample(t, tt.file)
			}
			got, ok := Compact(tt.cmd, in)
			if ok != tt.ok {
				t.Fatalf("ok=%v, want %v (got %q)", ok, tt.ok, got)
			}
			if ok && string(got) != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
			if !ok && got != nil {
				t.Errorf("non-nil output on false: %q", got)
			}
		})
	}
}

func TestCompactSavesBytes(t *testing.T) {
	for cmd, file := range map[string]string{"ss -tlnp": "ss_tlnp", "docker ps": "docker_ps", "df -h": "df_h"} {
		in := readSample(t, file)
		out, ok := Compact(cmd, in)
		if !ok || len(out) >= len(in) {
			t.Errorf("%s: ok=%v %d -> %d", cmd, ok, len(in), len(out))
		}
	}
}
