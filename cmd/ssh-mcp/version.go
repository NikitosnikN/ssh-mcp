package main

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// resolvedVersion returns the ldflags version, or the module version when the
// binary was built with `go install ...@vX.Y.Z`.
func resolvedVersion() string {
	if version != "dev" && version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

// resolvedCommit returns the ldflags commit or the VCS revision recorded by
// the Go toolchain, shortened to 7 characters.
func resolvedCommit() string {
	c := commit
	if c == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" {
					c = s.Value
				}
			}
		}
	}
	if len(c) > 7 {
		c = c[:7]
	}
	return c
}

// versionString is what `ssh-mcp --version` prints after the program name,
// e.g. "v1.0.0 (abc1234, go1.27.4, linux/amd64)".
func versionString() string {
	extra := runtime.Version() + ", " + runtime.GOOS + "/" + runtime.GOARCH
	if c := resolvedCommit(); c != "" {
		extra = c + ", " + extra
	}
	return fmt.Sprintf("%s (%s)", resolvedVersion(), extra)
}
