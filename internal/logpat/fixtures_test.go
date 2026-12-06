package logpat

import (
	"fmt"
	"math/rand"
	"strings"
)

// Deterministic generators of realistic log noise. Each returns lines.

type gen struct {
	r *rand.Rand
	t int // seconds since 14:00:00
}

func newGen(seed int64) *gen { return &gen{r: rand.New(rand.NewSource(seed))} }

func (g *gen) ip() string {
	return fmt.Sprintf("%d.%d.%d.%d", 1+g.r.Intn(222), g.r.Intn(256), g.r.Intn(256), 1+g.r.Intn(254))
}

func (g *gen) pid() int { return 1000 + g.r.Intn(60000) }

func (g *gen) port() int { return 1024 + g.r.Intn(60000) }

// tick advances the clock by 0-2 seconds.
func (g *gen) tick() { g.t += g.r.Intn(3) }

func (g *gen) clock() string {
	t := g.t
	return fmt.Sprintf("%02d:%02d:%02d", 14+t/3600, t/60%60, t%60)
}

func (g *gen) syslog(host, prog string, pid int, msg string) string {
	return fmt.Sprintf("Dec  6 %s %s %s[%d]: %s", g.clock(), host, prog, pid, msg)
}

var users = []string{"root", "admin", "ubuntu", "test", "oracle", "postgres", "git", "user", "ftpuser", "deploy"}

// sshdNoise is typical internet-scanner noise in auth.log / journal.
func (g *gen) sshdNoise(n int) []string {
	var out []string
	for len(out) < n {
		g.tick()
		ip, pid := g.ip(), g.pid()
		switch g.r.Intn(8) {
		case 0, 1:
			out = append(out, g.syslog("web1", "sshd", pid, fmt.Sprintf("Connection closed by authenticating user %s %s port %d [preauth]", users[g.r.Intn(len(users))], ip, g.port())))
		case 2:
			out = append(out, g.syslog("web1", "sshd", pid, fmt.Sprintf("Invalid user %s from %s port %d", users[g.r.Intn(len(users))], ip, g.port())))
			out = append(out, g.syslog("web1", "sshd", pid, fmt.Sprintf("Connection closed by invalid user %s %s port %d [preauth]", users[g.r.Intn(len(users))], ip, g.port())))
		case 3:
			out = append(out, g.syslog("web1", "sshd", pid, fmt.Sprintf("Failed password for invalid user %s from %s port %d ssh2", users[g.r.Intn(len(users))], ip, g.port())))
		case 4:
			out = append(out, g.syslog("web1", "sshd", pid, fmt.Sprintf("error: kex_exchange_identification: read: Connection reset by peer")))
			out = append(out, g.syslog("web1", "sshd", pid, fmt.Sprintf("Connection reset by %s port %d", ip, g.port())))
		case 5:
			out = append(out, g.syslog("web1", "sshd", pid, fmt.Sprintf("Unable to negotiate with %s port %d: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1 [preauth]", ip, g.port())))
		case 6:
			out = append(out, g.syslog("web1", "sshd", pid, fmt.Sprintf("banner exchange: Connection from %s port %d: invalid format", ip, g.port())))
		default:
			out = append(out, g.syslog("web1", "sshd", pid, fmt.Sprintf("Received disconnect from %s port %d:11: Bye Bye [preauth]", ip, g.port())))
		}
	}
	return out[:n]
}

var paths = []string{"/", "/api/v1/users", "/api/v1/orders", "/static/app.js", "/static/app.css", "/healthz", "/login", "/wp-login.php", "/.env", "/api/v1/items"}
var agents = []string{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36", "curl/8.4.0", "Go-http-client/1.1", "python-requests/2.31.0"}

// nginxAccess generates combined-format access log lines.
func (g *gen) nginxAccess(n int) []string {
	out := make([]string, n)
	for i := range out {
		g.tick()
		p := paths[g.r.Intn(len(paths))]
		if g.r.Intn(4) == 0 {
			p += fmt.Sprintf("?id=%d&t=%d", g.r.Intn(100000), g.r.Intn(1<<30))
		}
		status := []int{200, 200, 200, 200, 304, 404, 404, 499, 500, 502}[g.r.Intn(10)]
		out[i] = fmt.Sprintf(`%s - - [06/Dec/2026:%s +0000] "GET %s HTTP/1.1" %d %d "-" "%s"`,
			g.ip(), g.clock(), p, status, g.r.Intn(90000), agents[g.r.Intn(len(agents))])
	}
	return out
}

// nginxError generates error.log lines.
func (g *gen) nginxError(n int) []string {
	out := make([]string, n)
	for i := range out {
		g.tick()
		ts := "2026/12/06 " + g.clock()
		switch g.r.Intn(3) {
		case 0:
			out[i] = fmt.Sprintf(`%s [error] %d#%d: *%d connect() failed (111: Connection refused) while connecting to upstream, client: %s, server: example.com, request: "GET /api/v1/users HTTP/1.1", upstream: "http://127.0.0.1:8080/api/v1/users", host: "example.com"`,
				ts, 812, 812, g.r.Intn(1<<20), g.ip())
		case 1:
			out[i] = fmt.Sprintf(`%s [warn] %d#%d: *%d upstream server temporarily disabled while connecting to upstream, client: %s, server: example.com, request: "GET / HTTP/1.1", upstream: "http://127.0.0.1:8080/", host: "example.com"`,
				ts, 812, 812, g.r.Intn(1<<20), g.ip())
		default:
			out[i] = fmt.Sprintf(`%s [error] %d#%d: *%d open() "/var/www/html/%s" failed (2: No such file or directory), client: %s, server: example.com, request: "GET /%s HTTP/1.1", host: "example.com"`,
				ts, 812, 812, g.r.Intn(1<<20), paths[g.r.Intn(len(paths))][1:], g.ip(), paths[g.r.Intn(len(paths))][1:])
		}
	}
	return out
}

// dockerJSON generates structured app logs as printed by `docker logs --timestamps`.
func (g *gen) dockerJSON(n int) []string {
	out := make([]string, n)
	for i := range out {
		g.tick()
		ts := fmt.Sprintf("2026-12-06T%s.%09dZ", g.clock(), g.r.Intn(1e9))
		switch g.r.Intn(10) {
		case 0:
			out[i] = fmt.Sprintf(`%s {"level":"error","ts":"%s","msg":"db query failed","error":"context deadline exceeded","query_ms":%d,"req_id":"%s"}`, ts, ts, 3000+g.r.Intn(2000), g.uuid())
		case 1:
			out[i] = fmt.Sprintf(`%s {"level":"warn","msg":"slow request","path":"%s","dur_ms":%d,"req_id":"%s"}`, ts, paths[g.r.Intn(len(paths))], 800+g.r.Intn(900), g.uuid())
		default:
			out[i] = fmt.Sprintf(`%s {"level":"info","msg":"request handled","method":"GET","path":"%s","status":200,"dur_ms":%d,"req_id":"%s"}`, ts, paths[g.r.Intn(len(paths))], g.r.Intn(200), g.uuid())
		}
	}
	return out
}

func (g *gen) uuid() string {
	return fmt.Sprintf("%08x-%04x-4%03x-a%03x-%012x", g.r.Uint32(), g.r.Intn(1<<16), g.r.Intn(1<<12), g.r.Intn(1<<12), g.r.Int63n(1<<48))
}

// journalNoise generates kernel and systemd journal lines (short-iso style).
func (g *gen) journalNoise(n int) []string {
	var out []string
	host := "web1"
	for len(out) < n {
		g.tick()
		ts := fmt.Sprintf("2026-12-06T%s+0000", g.clock())
		pre := func(prog string, pid int, msg string) string {
			if pid > 0 {
				return fmt.Sprintf("%s %s %s[%d]: %s", ts, host, prog, pid, msg)
			}
			return fmt.Sprintf("%s %s %s: %s", ts, host, prog, msg)
		}
		switch g.r.Intn(7) {
		case 0:
			out = append(out, pre("systemd", 1, fmt.Sprintf("Started Session %d of User deploy.", g.r.Intn(9000))))
		case 1:
			out = append(out, pre("CRON", g.pid(), "(root) CMD (/usr/lib/php/sessionclean)"))
		case 2:
			out = append(out, pre("kernel", 0, fmt.Sprintf("[%d.%06d] IPv4: martian source %s from %s, on dev eth0", 100000+g.r.Intn(9999), g.r.Intn(999999), g.ip(), g.ip())))
		case 3:
			out = append(out, pre("systemd", 1, "nginx.service: Failed with result 'exit-code'."))
			out = append(out, pre("systemd", 1, "Failed to start A high performance web server."))
		case 4:
			out = append(out, pre("kernel", 0, fmt.Sprintf("[%d.%06d] Out of memory: Killed process %d (java) total-vm:%dkB", 100000+g.r.Intn(9999), g.r.Intn(999999), g.pid(), 4000000+g.r.Intn(999999))))
		case 5:
			out = append(out, pre("systemd-resolved", g.pid(), fmt.Sprintf("Server returned error NXDOMAIN, mitigating potential DNS violation DVE-2018-0001, retrying transaction with reduced feature level UDP")))
		default:
			out = append(out, pre("systemd", 1, fmt.Sprintf("Started Daily apt download activities. (%d)", g.r.Intn(5))))
		}
	}
	return out[:n]
}

const pyTraceback = `Traceback (most recent call last):
  File "/app/worker.py", line %d, in handle
    result = process(job)
  File "/app/worker.py", line %d, in process
    return client.fetch(job.url, timeout=5)
  File "/usr/lib/python3/site-packages/requests/api.py", line 59, in get
    return request("get", url, **kwargs)
requests.exceptions.ConnectionError: HTTPSConnectionPool(host='api.example.com', port=443): Max retries exceeded`

// pyApp generates a Python app log with multi-line tracebacks.
func (g *gen) pyApp(n int) []string {
	var out []string
	for len(out) < n {
		g.tick()
		ts := fmt.Sprintf("2026-12-06 %s,%03d", g.clock(), g.r.Intn(1000))
		switch g.r.Intn(5) {
		case 0:
			out = append(out, fmt.Sprintf("%s ERROR worker: job %d failed", ts, g.r.Intn(99999)))
			tb := fmt.Sprintf(pyTraceback, 40+g.r.Intn(9), 80+g.r.Intn(9))
			out = append(out, strings.Split(tb, "\n")...)
		case 1:
			out = append(out, fmt.Sprintf("%s WARNING worker: retrying job %d (attempt %d/3)", ts, g.r.Intn(99999), 1+g.r.Intn(3)))
		default:
			out = append(out, fmt.Sprintf("%s INFO worker: job %d done in %dms", ts, g.r.Intn(99999), g.r.Intn(900)))
		}
	}
	return out
}

// mixed10k is the benchmark fixture: a noisy host with several services.
func mixed10k() []string {
	g := newGen(42)
	var out []string
	out = append(out, g.sshdNoise(3500)...)
	out = append(out, g.nginxAccess(3000)...)
	out = append(out, g.nginxError(1200)...)
	out = append(out, g.journalNoise(1300)...)
	out = append(out, g.pyApp(1000)...)
	return out
}
