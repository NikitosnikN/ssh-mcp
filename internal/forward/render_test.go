package forward

import (
	"testing"
	"time"
)

func TestLine(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		in   Info
		want string
	}{
		{Info{ID: "f1", Name: "pg", Host: "prod", Kind: Local, Bind: "127.0.0.1:15432", Target: "localhost:5432",
			State: StateUp, Since: now.Add(-12 * time.Minute), Active: 2, Total: 37, Sent: 1200, Received: 34 << 20},
			"f1 pg prod L 127.0.0.1:15432 → localhost:5432 up 12m · conns 2 (37 total) · tx 1.2K rx 34.0M"},
		{Info{ID: "f2", Host: "prod", Kind: Remote, Bind: "127.0.0.1:8080", Target: "127.0.0.1:3000",
			State: StateReconnecting, Since: now.Add(-40 * time.Second), Attempt: 3, NextRetry: now.Add(4 * time.Second),
			Error: "dial tcp: connection refused", Reconnects: 1},
			"f2 prod R 127.0.0.1:8080 → local 127.0.0.1:3000 reconnecting 40s (attempt 3, next in 4s): dial tcp: connection refused · reconnects 1"},
		{Info{ID: "f3", Host: "db", Kind: Local, Bind: "127.0.0.1:6379", Target: "localhost:6379", State: StateUp,
			Since: now.Add(-3 * time.Hour), Total: 1, Failed: 1, LastErr: "localhost:6379: connect failed", LastErrAt: now.Add(-time.Minute)},
			"f3 db L 127.0.0.1:6379 → localhost:6379 up 3h · conns 0 (1 total, 1 failed) · tx 0B rx 0B\n  last conn error 1m ago: localhost:6379: connect failed"},
		{Info{ID: "f4", Host: "db", Kind: Local, Bind: "127.0.0.1:1", Target: "x:1", State: StateClosed},
			"f4 db L 127.0.0.1:1 → x:1 closed"},
	}
	for _, c := range cases {
		if got := Line(c.in, now); got != c.want {
			t.Errorf("Line:\n got %q\nwant %q", got, c.want)
		}
	}
}

func TestHint(t *testing.T) {
	cases := []struct {
		in   Info
		want string
	}{
		{Info{Kind: Local, Bind: "127.0.0.1:15432", Target: "localhost:5432"}, "connect: 127.0.0.1:15432  e.g. psql -h 127.0.0.1 -p 15432 -U <user> <db>"},
		{Info{Kind: Local, Bind: "0.0.0.0:8081", Target: "10.0.0.5:8080"}, "connect: 127.0.0.1:8081  e.g. http://127.0.0.1:8081/"},
		{Info{Kind: Local, Bind: "[::1]:9000", Target: "localhost:80"}, "connect: [::1]:9000  e.g. http://[::1]:9000/"},
		{Info{Kind: Local, Bind: "127.0.0.1:7000", Target: "localhost:7000"}, "connect: 127.0.0.1:7000"},
		{Info{Kind: Remote, Host: "prod", Bind: "127.0.0.1:8080", Target: "127.0.0.1:3000"}, "on prod connect to 127.0.0.1:8080; traffic goes to local 127.0.0.1:3000"},
	}
	for _, c := range cases {
		if got := Hint(c.in); got != c.want {
			t.Errorf("Hint(%+v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestAge(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Second: "0s", 45 * time.Second: "45s", 12 * time.Minute: "12m",
		3*time.Hour + 5*time.Minute: "3h5m", 72 * time.Hour: "3d",
	} {
		if got := Age(d); got != want {
			t.Errorf("Age(%v) = %q, want %q", d, got, want)
		}
	}
}
