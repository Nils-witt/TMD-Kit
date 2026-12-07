// Package buildinfo exposes version information about the running binary.
//
// Release builds of every TMD service set the variables below via the
// linker, e.g.
//
//	go build -ldflags "-X nilswitt.dev/tmd-kit/buildinfo.Version=v1.2.3 \
//	  -X nilswitt.dev/tmd-kit/buildinfo.Commit=abc123 \
//	  -X nilswitt.dev/tmd-kit/buildinfo.BuildTime=2026-01-01T00:00:00Z"
//
// Values left unset fall back to the VCS data the Go toolchain embeds when
// building inside a git checkout.
package buildinfo

import (
	"runtime/debug"
	"strconv"
)

// Set via -ldflags "-X ...". They must stay plain string variables, and are
// exported only so the linker flags read the same in every service: read
// them through Get.
var (
	Version   string
	Commit    string
	BuildTime string
)

// Info describes the running build.
type Info struct {
	// Version is the release tag (e.g. v1.2.3), or "dev" when unknown.
	Version string `json:"version"`
	// Commit is the full git commit hash, empty when unknown.
	Commit string `json:"commit"`
	// CommitTime is the commit timestamp (RFC 3339), empty when unknown.
	CommitTime string `json:"commit_time"`
	// BuildTime is the build timestamp (RFC 3339), empty when unknown.
	BuildTime string `json:"build_time"`
	// Modified reports whether the working tree had uncommitted changes.
	Modified bool `json:"modified"`
	// GoVersion is the Go toolchain that built the binary.
	GoVersion string `json:"go_version"`
}

// Get returns the build information of the running binary.
func Get() Info {
	bi, _ := debug.ReadBuildInfo()
	return resolve(bi, Version, Commit, BuildTime)
}

func resolve(bi *debug.BuildInfo, ldVersion, ldCommit, ldBuildTime string) Info {
	info := Info{Version: ldVersion, Commit: ldCommit, BuildTime: ldBuildTime}
	if bi != nil {
		info.fromBuildInfo(bi)
	}

	if info.Version == "" {
		info.Version = "dev"
	}

	return info
}

// fromBuildInfo fills in what the linker flags left empty from the Go and
// VCS information embedded in the binary.
func (info *Info) fromBuildInfo(bi *debug.BuildInfo) {
	info.GoVersion = bi.GoVersion
	for _, s := range bi.Settings {
		info.applySetting(s)
	}

	if info.Version == "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		info.Version = bi.Main.Version
	}
}

func (info *Info) applySetting(s debug.BuildSetting) {
	switch s.Key {
	case "vcs.revision":
		if info.Commit == "" {
			info.Commit = s.Value
		}
	case "vcs.time":
		info.CommitTime = s.Value
	case "vcs.modified":
		info.Modified, _ = strconv.ParseBool(s.Value)
	}
}
