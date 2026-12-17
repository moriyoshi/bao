package toolchain

import (
	"reflect"
	"testing"
)

func TestVerifiedGo(t *testing.T) {
	for out, want := range map[string]string{
		"go version go1.27.5 linux/arm64":           "go1.27.5",
		"go version go1.26.11 X:nocoverageredesign": "go1.26.11",
		"gccgo (GCC) 14.2.0":                        "",
		"":                                          "",
	} {
		if got := GoReleaseOf(out); got != want {
			t.Errorf("GoReleaseOf(%q) = %q, want %q", out, got, want)
		}
	}
	for _, c := range []struct {
		release, target string
		want            bool
	}{
		{"go1.26.11", "darwin/arm64", true},
		{"go1.26.11", "windows/amd64", true},
		{"go1.27.5", "linux/386", true},
		{"go1.27.5", "darwin/arm64", false},
		{"go1.27.5", "", true},
		{"go1.27.4", "linux/arm64", false},
		{"go1.26.10", "", false},
		{"", "", false},
	} {
		if got := GoVerified(c.release, c.target); got != c.want {
			t.Errorf("GoVerified(%q, %q) = %v", c.release, c.target, got)
		}
	}
	if got, want := VerifiedGoFor("linux/arm64"), []string{"go1.26.11", "go1.27.5"}; !reflect.DeepEqual(got, want) {
		t.Errorf("VerifiedGoFor(linux/arm64) = %v", got)
	}
	if got, want := VerifiedGoFor("darwin/amd64"), []string{"go1.26.11"}; !reflect.DeepEqual(got, want) {
		t.Errorf("VerifiedGoFor(darwin/amd64) = %v", got)
	}
}
