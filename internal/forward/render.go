package forward

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Line renders one forward as a single status line, e.g.
//
//	f1 pg prod L 127.0.0.1:15432 → localhost:5432 up 12m · conns 2 (37 total) · tx 1.2K rx 34.0M
//
// L binds locally and dials on the host; R binds on the host and dials locally.
func Line(in Info, now time.Time) string {
	var b strings.Builder
	b.WriteString(in.ID)
	if in.Name != "" {
		b.WriteString(" " + in.Name)
	}
	b.WriteString(" " + in.Host + " ")
	if in.Kind == Remote {
		fmt.Fprintf(&b, "R %s → local %s", in.Bind, in.Target)
	} else {
		fmt.Fprintf(&b, "L %s → %s", in.Bind, in.Target)
	}
	b.WriteString(" " + in.State)
	if in.State != StateClosed {
		b.WriteString(" " + Age(now.Sub(in.Since)))
	}
	switch {
	case in.State == StateReconnecting && in.Attempt > 0:
		fmt.Fprintf(&b, " (attempt %d", in.Attempt)
		if !in.NextRetry.IsZero() {
			fmt.Fprintf(&b, ", next in %s", Age(in.NextRetry.Sub(now)))
		}
		b.WriteString(")")
	}
	if in.Error != "" {
		b.WriteString(": " + in.Error)
	}
	if in.Reconnects > 0 {
		fmt.Fprintf(&b, " · reconnects %d", in.Reconnects)
	}
	if in.Total > 0 {
		fmt.Fprintf(&b, " · conns %d (%d total", in.Active, in.Total)
		if in.Failed > 0 {
			fmt.Fprintf(&b, ", %d failed", in.Failed)
		}
		fmt.Fprintf(&b, ") · tx %s rx %s", Size(in.Sent), Size(in.Received))
	}
	if in.LastErr != "" && in.Failed > 0 {
		fmt.Fprintf(&b, "\n  last conn error %s ago: %s", Age(now.Sub(in.LastErrAt)), in.LastErr)
	}
	return b.String()
}

// Age renders a duration compactly: 45s, 12m, 3h5m, 2d.
func Age(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d.Round(time.Second)/time.Second)) + "s"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + "m"
	case d < 48*time.Hour:
		h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
		if m == 0 {
			return strconv.Itoa(h) + "h"
		}
		return fmt.Sprintf("%dh%dm", h, m)
	}
	return strconv.Itoa(int(d/(24*time.Hour))) + "d"
}

// Size renders a byte count: 512B, 1.2K, 34.0M.
func Size(n int64) string {
	const units = "KMGT"
	if n < 1024 {
		return strconv.FormatInt(n, 10) + "B"
	}
	v := float64(n)
	i := -1
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.1f%c", v, units[i])
}

// wellKnown maps target ports to a client command template; %h and %p are
// replaced by the local host and port.
var wellKnown = map[string]string{
	"22":    "ssh -p %p user@%h",
	"80":    "http://%h:%p/",
	"443":   "https://%h:%p/",
	"2375":  "docker -H tcp://%h:%p ps",
	"3000":  "http://%h:%p/",
	"3306":  "mysql -h %h -P %p -u <user> -p",
	"5000":  "http://%h:%p/",
	"5432":  "psql -h %h -p %p -U <user> <db>",
	"5601":  "http://%h:%p/",
	"5672":  "amqp://%h:%p/",
	"6379":  "redis-cli -h %h -p %p",
	"8000":  "http://%h:%p/",
	"8080":  "http://%h:%p/",
	"8443":  "https://%h:%p/",
	"9000":  "http://%h:%p/",
	"9090":  "http://%h:%p/",
	"9200":  "curl http://%h:%p/",
	"11211": "nc %h %p",
	"15672": "http://%h:%p/",
	"27017": "mongosh mongodb://%h:%p/",
}

// Hint tells how to use a forward: the address to connect to and, for
// well-known target ports, a client command.
func Hint(in Info) string {
	if in.Kind == Remote {
		return fmt.Sprintf("on %s connect to %s; traffic goes to local %s", in.Host, in.Bind, in.Target)
	}
	host, port, err := net.SplitHostPort(in.Bind)
	if err != nil {
		return "connect to " + in.Bind
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, port)
	_, tport, _ := net.SplitHostPort(in.Target)
	if tmpl, ok := wellKnown[tport]; ok {
		cmd := strings.NewReplacer("%h:%p", addr, "%h", host, "%p", port).Replace(tmpl)
		return "connect: " + addr + "  e.g. " + cmd
	}
	return "connect: " + addr
}
