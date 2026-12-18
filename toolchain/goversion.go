package toolchain

import "strings"

// VerifiedGo is a stock Go release whose linker has built and run consumers of
// generated packages for Targets in Bao's verification suites.
type VerifiedGo struct {
	Version string   `json:"version"`
	Targets []string `json:"targets"`
}

// VerifiedGoReleases lists the verified consumer Go releases. go1.26.11 is
// verified on every target. go1.27.5 is verified on the Linux targets, which
// the linux-arm64-go1.27.5 and linux-amd64-go1.27.5 CI jobs run with it as
// the consumer.
func VerifiedGoReleases() []VerifiedGo {
	var all, linux []string
	for _, t := range Targets() {
		all = append(all, t.Name)
		if strings.HasPrefix(t.Name, "linux/") {
			linux = append(linux, t.Name)
		}
	}
	return []VerifiedGo{{"go1.26.11", all}, {"go1.27.5", linux}}
}

// GoReleaseOf returns the release in `go version` output, such as go1.27.5
// in "go version go1.27.5 linux/arm64", or "" when there is none.
func GoReleaseOf(versionOutput string) string {
	fields := strings.Fields(versionOutput)
	if len(fields) >= 3 && fields[0] == "go" && fields[1] == "version" {
		return fields[2]
	}
	return ""
}

// GoVerified reports whether release, such as go1.27.5, is a verified
// consumer Go for target; an empty target matches any target.
func GoVerified(release, target string) bool {
	for _, v := range VerifiedGoReleases() {
		if v.Version != release {
			continue
		}
		if target == "" {
			return true
		}
		for _, t := range v.Targets {
			if t == target {
				return true
			}
		}
	}
	return false
}

// VerifiedGoFor lists the verified consumer Go releases for target.
func VerifiedGoFor(target string) []string {
	var out []string
	for _, v := range VerifiedGoReleases() {
		if GoVerified(v.Version, target) {
			out = append(out, v.Version)
		}
	}
	return out
}
