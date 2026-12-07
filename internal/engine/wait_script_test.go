package engine

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func mustPlan(t *testing.T, req core.WaitRequest) *waitPlan {
	t.Helper()
	p, err := planWait(req)
	if err != nil {
		t.Fatalf("planWait: %v", err)
	}
	return p
}

func TestBuildWaitScriptGolden(t *testing.T) {
	p := mustPlan(t, core.WaitRequest{
		For: []core.WaitCond{
			{HTTP: "http://127.0.0.1:8080/it's", Status: 204},
			{Job: "j1"},
			{File: "~/a b", Absent: true},
		},
		Timeout: "10s", Interval: "500ms",
	})
	s := buildWaitScript(p)
	for _, want := range []string{
		"ANY=0; NR=2; SECS=10; DL=; T0=$(now) && DL=$((T0+SECS))\n",
		`A1='http://127.0.0.1:8080/it'\''s'` + "\n",
		"S1='204'\n",
		`[ "$_c" = "$S1" ]`,
		`A3="$HOME"/'a b'` + "\n",
		"R3=$?",
		"sleep 0.500 2>/dev/null || sleep 1",
		`rep 1 "$R1" "$V1"`,
		`rep 3 "$R3" "$V3"`,
		"[ $DONE -eq 1 ]\n}\nexit $?\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	// The job condition has no remote part, and absent inverts the file check.
	for _, bad := range []string{"w2()", "R2=", "@K@", "@INV@", "@STATUS@"} {
		if strings.Contains(s, bad) {
			t.Errorf("script must not contain %q", bad)
		}
	}
	if !strings.Contains(s, "if [ $r -eq 0 ]; then r=1; elif") {
		t.Error("absent file check is not inverted")
	}
}

func TestBuildWaitScriptAnyAndUserValuesQuoted(t *testing.T) {
	evil := `x'; rm -rf / #"$(id)` + "`id`"
	p := mustPlan(t, core.WaitRequest{
		Any: true,
		For: []core.WaitCond{{Cmd: evil, Contains: evil}, {Process: evil, Absent: true}},
	})
	s := buildWaitScript(p)
	if !strings.Contains(s, "ANY=1; NR=2;") {
		t.Error("any flag missing")
	}
	// The raw value must only appear inside the quoted assignment lines.
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, "rm -rf") && !strings.HasPrefix(line, "A1=") && !strings.HasPrefix(line, "B1=") && !strings.HasPrefix(line, "A2=") {
			t.Errorf("user value outside an assignment: %q", line)
		}
	}
}

func TestParseWaitOutput(t *testing.T) {
	obs, problem := parseWaitOutput("R\t1\t1\tlistening\nR\t3\t0\tnot running\nnoise\nR\tx\t1\tbad\nR\t2\t0\t\n")
	if problem != "" {
		t.Errorf("problem %q", problem)
	}
	want := map[int]waitObs{0: {true, "listening"}, 2: {false, "not running"}, 1: {false, ""}}
	if len(obs) != len(want) {
		t.Fatalf("obs %v", obs)
	}
	for k, v := range want {
		if obs[k] != v {
			t.Errorf("obs[%d] = %v, want %v", k, obs[k], v)
		}
	}
	_, problem = parseWaitOutput("X\tinvalid pattern in condition 2\n")
	if problem != "invalid pattern in condition 2" {
		t.Errorf("problem %q", problem)
	}
}

// runScript executes the generated script with the local sh, like the host would.
func runScript(t *testing.T, p *waitPlan) (map[int]waitObs, int) {
	t.Helper()
	cmd := exec.Command("sh", "-s")
	cmd.Stdin = strings.NewReader(buildWaitScript(p))
	cmd.Dir = t.TempDir()
	out, err := cmd.Output()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	obs, _ := parseWaitOutput(string(out))
	return obs, code
}

func TestScriptRunsWithPlainSh(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	p := mustPlan(t, core.WaitRequest{
		For: []core.WaitCond{
			{File: "/definitely/missing/file"},
			{File: "/definitely/missing/file", Absent: true},
			{Cmd: "echo hello; exit 0", Contains: "ell"},
			{Cmd: "exit 4"},
		},
		Timeout: "1s", Interval: "200ms",
	})
	start := time.Now()
	obs, code := runScript(t, p)
	if code != 1 {
		t.Errorf("exit %d, want 1 (not all met)", code)
	}
	if time.Since(start) > 8*time.Second {
		t.Errorf("script ran %s for a 1s timeout", time.Since(start))
	}
	want := []waitObs{{false, "missing"}, {true, "missing"}, {true, "exit 0"}, {false, "exit 4"}}
	for i, w := range want {
		if obs[i] != w {
			t.Errorf("cond %d = %+v, want %+v", i+1, obs[i], w)
		}
	}
}
