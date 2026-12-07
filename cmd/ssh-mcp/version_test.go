package main

import (
	"runtime"
	"strings"
	"testing"
)

func TestVersionString(t *testing.T) {
	oldV, oldC := version, commit
	t.Cleanup(func() { version, commit = oldV, oldC })

	version, commit = "v1.2.3", "0123456789abcdef"
	got := versionString()
	want := "v1.2.3 (0123456, " + runtime.Version() + ", " + runtime.GOOS + "/" + runtime.GOARCH + ")"
	if got != want {
		t.Errorf("versionString() = %q, want %q", got, want)
	}

	version, commit = "dev", ""
	if got := resolvedVersion(); got == "" || strings.Contains(got, "devel") {
		t.Errorf("resolvedVersion() = %q", got)
	}
}
