package version

import (
	"os"
	"strings"
	"testing"
)

func TestVersionIsEmbeddedFromFile(t *testing.T) {
	b, err := os.ReadFile("version")
	if err != nil {
		t.Fatalf("version file: %v", err)
	}
	want := strings.TrimSpace(string(b))
	if want == "" {
		t.Fatal("version file is empty")
	}
	if Version != want {
		t.Fatalf("Version = %q, want %q", Version, want)
	}
	if strings.ContainsAny(Version, "\r\n") {
		t.Fatalf("Version carries whitespace: %q", Version)
	}
	if !strings.HasPrefix(Version, "v") {
		t.Fatalf("Version = %q, want a v-prefixed release string", Version)
	}
}
