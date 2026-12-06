package facts

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files")

// loadFixture reads testdata/<name>.in, replacing the readable "@@S " marker
// with the real record-separator marker emitted by Script.
func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+".in"))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.ReplaceAll(string(b), "@@S ", sectionMark))
}

func TestParseUbuntu(t *testing.T) {
	f := Parse(loadFixture(t, "ubuntu"))
	if f.Hostname != "ax52-host13" || f.OS != "Ubuntu 24.04.5 LTS" || f.Kernel != "6.8.0-151-generic" {
		t.Errorf("ident: %q %q %q", f.Hostname, f.OS, f.Kernel)
	}
	if f.Uptime < 12*24*time.Hour || f.Uptime > 13*24*time.Hour {
		t.Errorf("uptime %v", f.Uptime)
	}
	if f.Load != [3]float64{0.21, 0.30, 0.28} || f.CPUs != 16 {
		t.Errorf("load/cpu: %v %d", f.Load, f.CPUs)
	}
	if f.MemTotal != 65810392*1024 || f.MemUsed != (65810392-59000000)*1024 {
		t.Errorf("mem: %d/%d", f.MemUsed, f.MemTotal)
	}
	if f.SwapTotal == 0 || f.SwapUsed != 0 {
		t.Errorf("swap: %d/%d", f.SwapUsed, f.SwapTotal)
	}
	var mounts []string
	for _, d := range f.Disks {
		mounts = append(mounts, d.Mount)
	}
	if !reflect.DeepEqual(mounts, []string{"/", "/boot"}) {
		t.Errorf("disks: %v", mounts)
	}
	if len(f.Raid) != 3 || f.Raid[0].Name != "md2" || f.Raid[0].Level != "raid5" || f.Raid[0].Degraded {
		t.Errorf("raid: %+v", f.Raid)
	}
	if !reflect.DeepEqual(f.FailedUnits, []string{"motd-news.service"}) {
		t.Errorf("failed: %v", f.FailedUnits)
	}
	if len(f.TopCPU) != 5 || f.TopCPU[0].PID != 1234 || f.TopCPU[0].CPU != 12 || f.TopMem[0].Cmd != "postgres" {
		t.Errorf("procs: %+v / %+v", f.TopCPU, f.TopMem)
	}
	if f.Docker == nil || f.Docker.Running != 3 || f.Docker.Total != 4 || !reflect.DeepEqual(f.Docker.Bad, []string{"api"}) {
		t.Errorf("docker: %+v", f.Docker)
	}
	if !f.RebootRequired || f.Upgradable != 2 || !f.Bwrap {
		t.Errorf("pending: %v %d %v", f.RebootRequired, f.Upgradable, f.Bwrap)
	}
	if f.NTPSynced == nil || !*f.NTPSynced || len(f.Errors) != 1 {
		t.Errorf("ntp/errors: %v %v", f.NTPSynced, f.Errors)
	}
	// nginx on :80 appears three times but must be deduplicated.
	n := 0
	for _, p := range f.Ports {
		if p.Port == 80 {
			n++
		}
	}
	if n != 1 {
		t.Errorf("port 80 entries: %d (%+v)", n, f.Ports)
	}
}

func TestParseAlpine(t *testing.T) {
	f := Parse(loadFixture(t, "alpine"))
	if f.Hostname != "alpine-box" || f.CPUs != 2 || f.Upgradable != -1 {
		t.Errorf("%+v", f)
	}
	// No MemAvailable: free+buffers+cached = 400000 kB.
	if f.MemUsed != 600000*1024 {
		t.Errorf("mem used %d", f.MemUsed)
	}
	if len(f.Disks) != 1 || f.Disks[0].Pct != 90 || f.Disks[0].FS != "" {
		t.Errorf("disks: %+v", f.Disks)
	}
	if f.Docker != nil || f.NTPSynced != nil || len(f.Raid) != 0 || len(f.Ports) != 0 {
		t.Errorf("expected absent sections: %+v", f)
	}
	if f.TopCPU[0].Cmd != "init" {
		t.Errorf("cmd basename: %+v", f.TopCPU)
	}
}

func TestParseDegradedRaid(t *testing.T) {
	f := Parse(loadFixture(t, "degraded"))
	if len(f.Raid) != 2 {
		t.Fatalf("raid: %+v", f.Raid)
	}
	if !f.Raid[0].Degraded || f.Raid[0].State != "degraded, rebuilding" || f.Raid[0].Level != "raid1" {
		t.Errorf("md0: %+v", f.Raid[0])
	}
	if !f.Raid[1].Degraded || f.Raid[1].State != "inactive" {
		t.Errorf("md1: %+v", f.Raid[1])
	}
	if f.NTPSynced == nil || *f.NTPSynced {
		t.Errorf("ntp: %v", f.NTPSynced)
	}
	if f.Docker == nil || !reflect.DeepEqual(f.Docker.Bad, []string{"a"}) {
		t.Errorf("docker: %+v", f.Docker)
	}
}

func TestParseEmpty(t *testing.T) {
	for _, in := range []string{"", "garbage\nno markers", sectionMark, sectionMark + "host"} {
		f := Parse([]byte(in))
		if f.Hostname != "" || f.Upgradable != -1 || f.Docker != nil {
			t.Errorf("%q: %+v", in, f)
		}
		_ = f.Render()
	}
}

func TestRenderGolden(t *testing.T) {
	for _, name := range []string{"ubuntu", "alpine", "degraded"} {
		t.Run(name, func(t *testing.T) {
			got := Parse(loadFixture(t, name)).Render() + "\n"
			p := filepath.Join("testdata", name+".golden")
			if *update {
				if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("missing golden (run with -update): %v", err)
			}
			if got != string(want) {
				t.Errorf("render mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
			}
		})
	}
}

func TestJSON(t *testing.T) {
	b, err := json.Marshal(Parse(loadFixture(t, "ubuntu")))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{`"failed_units"`, `"top_cpu"`, `"reboot_required":true`, `"mem_total"`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("missing %s in %s", k, b)
		}
	}
}

type localExec struct{}

func (localExec) Exec(ctx context.Context, cmd string, stdout, stderr io.Writer) (int, error) {
	c := exec.CommandContext(ctx, "bash", "-c", cmd)
	c.Stdout, c.Stderr = stdout, stderr
	err := c.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), nil
	}
	return 0, err
}

func TestScriptLocal(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f, err := Collect(ctx, localExec{})
	if err != nil {
		t.Fatal(err)
	}
	if f.Hostname == "" {
		t.Error("empty hostname")
	}
	t.Log("\n" + f.Render())

	out, err := exec.CommandContext(ctx, "bash", "-c", Script()).Output()
	if err != nil {
		t.Fatal(err)
	}
	if Parse(out).Hostname == "" {
		t.Error("direct run: empty hostname")
	}
}
