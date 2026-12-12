package e2emock

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCopyCLI(t *testing.T) {
	h := start(t, "")
	remote := h.srv.Root()
	src := filepath.Join(h.local, "site")
	write(t, filepath.Join(src, "index.html"), "<h1>mock</h1>")
	write(t, filepath.Join(src, "js", "app.js"), "run()")

	// Relative local paths are resolved by the client against its cwd (h.dir).
	r := h.cli(0, "cp", "-r", "work/site", alias+":"+remote+"/")
	contains(t, r.stdout, "uploaded "+src+" → "+alias+":"+filepath.Join(remote, "site"), "2 files", "2 dirs")
	if got := readFile(t, filepath.Join(remote, "site", "js", "app.js")); got != "run()" {
		t.Fatalf("remote file %q", got)
	}

	write(t, filepath.Join(remote, "logs", "app.log"), "line1\n")
	h.cli(0, "cp", alias+":"+filepath.Join(remote, "logs", "app.log"), h.local+"/")
	if got := readFile(t, filepath.Join(h.local, "app.log")); got != "line1\n" {
		t.Fatalf("downloaded %q", got)
	}
	h.cli(0, "cp", "-r", alias+":"+filepath.Join(remote, "logs"), filepath.Join(h.local, "logs-copy"))
	if got := readFile(t, filepath.Join(h.local, "logs-copy", "app.log")); got != "line1\n" {
		t.Fatalf("downloaded tree %q", got)
	}

	// The real policy runs in the server: sensitive paths are denied.
	r = h.cli(1, "cp", alias+":/etc/shadow", h.local+"/")
	contains(t, r.stdout+r.stderr, "sensitive")
	// Directories need -r; a missing source is reported.
	h.cli(1, "cp", alias+":"+filepath.Join(remote, "logs"), h.local+"/")
	r = h.cli(1, "cp", alias+":"+filepath.Join(remote, "nope"), h.local+"/")
	contains(t, r.stdout+r.stderr, "not found")
}

var (
	idRe   = regexp.MustCompile(`(?m)^(f\d+) `)
	bindRe = regexp.MustCompile(` [LR] (\S+) → `)
)

func find(t *testing.T, re *regexp.Regexp, s string) string {
	t.Helper()
	m := re.FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("%s not in %q", re, s)
	}
	return m[1]
}

type info struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	State      string `json:"state"`
	Bind       string `json:"bind"`
	Attempt    int    `json:"attempt"`
	Reconnects int    `json:"reconnects"`
	Total      int    `json:"total"`
	Sent       int    `json:"sent"`
}

func (h *harness) forwards() []info {
	h.t.Helper()
	r := h.cli(0, "--json", "forward", "list")
	var resp struct {
		Data []info `json:"data"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &resp); err != nil {
		h.t.Fatalf("list json: %v\n%s", err, r.stdout)
	}
	return resp.Data
}

func (h *harness) waitForward(id string, cond func(info) bool) info {
	h.t.Helper()
	var got info
	waitFor(h.t, "forward "+id, func() bool {
		for _, in := range h.forwards() {
			if in.ID == id && cond(in) {
				got = in
				return true
			}
		}
		return false
	})
	return got
}

func TestForwardLocalSurvivesDropsAndOutages(t *testing.T) {
	h := start(t, "")
	target := echoServer(t)

	r := h.cli(0, "forward", alias, "0:"+target)
	contains(t, r.stdout, " up", "connect: 127.0.0.1:", "target ok")
	id, bind := find(t, idRe, r.stdout), find(t, bindRe, r.stdout)
	if got := talk(bind, "a"); got != "echo:a" {
		t.Fatalf("through forward: %q", got)
	}

	// A dropped connection is replaced at once.
	h.srv.DropConnections()
	h.waitForward(id, func(in info) bool { return in.State == "up" && in.Reconnects == 1 })
	if got := talk(bind, "b"); got != "echo:b" {
		t.Fatalf("after drop: %q", got)
	}

	// An outage: reconnect attempts with backoff, then recovery on the same port.
	h.srv.RefuseConnections(true)
	h.srv.DropConnections()
	h.waitForward(id, func(in info) bool { return in.State == "reconnecting" && in.Attempt >= 1 })
	list := h.cli(0, "forward", "list")
	contains(t, list.stdout, id+" "+alias+" L "+bind+" → "+target+" reconnecting", "attempt")
	h.srv.RefuseConnections(false)
	in := h.waitForward(id, func(in info) bool { return in.State == "up" && in.Reconnects == 2 })
	if in.Bind != bind {
		t.Fatalf("bind moved: %s -> %s", bind, in.Bind)
	}
	if got := talk(bind, "c"); got != "echo:c" {
		t.Fatalf("after outage: %q", got)
	}
	if in := h.waitForward(id, func(in info) bool { return in.Total >= 3 }); in.Sent < 6 {
		t.Fatalf("traffic not counted: %+v", in)
	}

	h.cli(0, "forward", "close", id)
	if _, err := net.DialTimeout("tcp", bind, time.Second); err == nil {
		t.Fatal("closed forward still listening")
	}
	contains(t, h.cli(0, "forward").stdout, "no forwards")
}

func TestForwardReverse(t *testing.T) {
	h := start(t, "")
	target := echoServer(t)
	r := h.cli(0, "forward", alias, "-R", "0:"+target)
	contains(t, r.stdout, " R ", "→ local "+target, "on "+alias+" connect to")
	id, bind := find(t, idRe, r.stdout), find(t, bindRe, r.stdout)
	// The emulated host listens on this machine's 127.0.0.1.
	if got := talk(bind, "r"); got != "echo:r" {
		t.Fatalf("through reverse forward: %q", got)
	}
	h.srv.DropConnections()
	h.waitForward(id, func(in info) bool { return in.State == "up" && in.Reconnects == 1 })
	waitFor(t, "reverse forward answers again", func() bool { return talk(bind, "r2") == "echo:r2" })
	h.cli(0, "forward", "close", "all")
}

func TestForwardPresetAutostart(t *testing.T) {
	target := echoServer(t)
	h := start(t, `forwards:
  echo:
    host: mock
    remote: "`+target+`"
    local: "127.0.0.1:0"
    autostart: true
`)
	var in info
	waitFor(t, "autostarted preset", func() bool {
		for _, f := range h.forwards() {
			if f.Name == "echo" && f.State == "up" {
				in = f
				return true
			}
		}
		return false
	})
	if got := talk(in.Bind, "p"); got != "echo:p" {
		t.Fatalf("preset forward: %q", got)
	}
	r := h.cli(0, "forward", "echo")
	contains(t, r.stdout, "already open: "+in.ID+" echo")
}

func TestForwardHostDownAtOpen(t *testing.T) {
	h := start(t, "")
	h.srv.RefuseConnections(true)
	r := h.cli(1, "forward", alias, "0:127.0.0.1:1")
	contains(t, r.stdout+r.stderr, "forward:")
	contains(t, h.cli(0, "forward").stdout, "no forwards")
}

// TestMCPAgent drives cp and forward through the MCP endpoint, where the
// agent restrictions apply.
func TestMCPAgent(t *testing.T) {
	h := start(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2emock", Version: "0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: h.url + "/mcp", DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	callTool := func(name string, args map[string]any) (string, bool) {
		t.Helper()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return res.Content[0].(*mcp.TextContent).Text, res.IsError
	}
	remote := h.srv.Root()

	write(t, filepath.Join(h.local, "report.txt"), "data")
	if text, isErr := callTool("cp", map[string]any{"action": "upload", "host": alias,
		"local": filepath.Join(h.local, "report.txt"), "remote": remote + "/"}); isErr {
		t.Fatalf("upload inside local_roots: %s", text)
	}
	if got := readFile(t, filepath.Join(remote, "report.txt")); got != "data" {
		t.Fatalf("remote %q", got)
	}
	// Outside transfer.local_roots and sensitive local paths are refused.
	write(t, filepath.Join(h.dir, "home", ".ssh", "id_ed25519"), "KEY")
	for _, local := range []string{h.cfgPath(), filepath.Join(h.dir, "home", ".ssh", "id_ed25519")} {
		text, isErr := callTool("cp", map[string]any{"action": "upload", "host": alias, "local": local, "remote": remote + "/"})
		if !isErr || !strings.Contains(text, "denied") {
			t.Errorf("upload of %s: %v %s", local, isErr, text)
		}
	}
	text, isErr := callTool("cp", map[string]any{"action": "download", "host": alias,
		"local": filepath.Join(h.local, "back.txt"), "remote": filepath.Join(remote, "report.txt")})
	if isErr || readFile(t, filepath.Join(h.local, "back.txt")) != "data" {
		t.Fatalf("download: %s", text)
	}

	target := echoServer(t)
	text, isErr = callTool("forward", map[string]any{"action": "open", "host": alias, "remote": target, "local": "127.0.0.1:0"})
	if isErr {
		t.Fatalf("forward open: %s", text)
	}
	if got := talk(find(t, bindRe, text), "m"); got != "echo:m" {
		t.Fatalf("agent forward: %q", got)
	}
	if text, isErr = callTool("forward", map[string]any{"action": "open", "host": alias, "remote": "8080", "local": "3000", "reverse": true}); !isErr ||
		!strings.Contains(text, "remote_forwards") {
		t.Fatalf("reverse forward by an agent must be refused: %s", text)
	}
	if text, isErr = callTool("forward", map[string]any{"action": "open", "host": alias, "remote": target, "local": "0.0.0.0:0"}); !isErr {
		t.Fatalf("non-loopback bind by an agent must be refused: %s", text)
	}
	if text, _ = callTool("forward", map[string]any{"action": "list"}); !strings.Contains(text, " up") {
		t.Fatalf("list: %s", text)
	}
	if text, isErr = callTool("forward", map[string]any{"action": "close", "id": "all"}); isErr || !strings.Contains(text, "closed") {
		t.Fatalf("close: %s", text)
	}
}
