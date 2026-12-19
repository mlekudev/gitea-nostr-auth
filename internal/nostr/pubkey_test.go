package nostr

import (
	"net"
	"strings"
	"testing"
)

const testPubkey = "538955475ccb8d83a8fadd2a1ed18436c474ca4d670640ea8a4b9154d168b5db"

func TestUsernameFromPubkeyIsDeterministicAndKeyDerived(t *testing.T) {
	got := UsernameFromPubkey(testPubkey)
	if got != "npub538955475ccb8d83" {
		t.Fatalf("UsernameFromPubkey = %q", got)
	}
	if got != UsernameFromPubkey(testPubkey) {
		t.Fatal("username is not deterministic")
	}
	if got != UsernameFromPubkey(strings.ToUpper(testPubkey)) {
		t.Fatal("username depends on hex case")
	}
	if strings.ContainsAny(got, "@ /#") {
		t.Fatalf("username %q is not safe for a forge account name", got)
	}
	if UsernameFromPubkey(testPubkey) == UsernameFromPubkey("aa"+testPubkey[2:]) {
		t.Fatal("distinct pubkeys produced the same username")
	}
}

func TestGeneratePlaceholderEmail(t *testing.T) {
	got := GeneratePlaceholderEmail(testPubkey)
	if !strings.HasSuffix(got, "@nostr.invalid") {
		t.Fatalf("placeholder email = %q", got)
	}
	if !strings.HasPrefix(got, UsernameFromPubkey(testPubkey)) {
		t.Fatalf("placeholder email does not use the account name: %q", got)
	}
}

func TestSanitizeText(t *testing.T) {
	if got := SanitizeText("  a\x00b\x1fc  ", 64); got != "abc" {
		t.Errorf("SanitizeText = %q", got)
	}
	if got := SanitizeText(strings.Repeat("a", 100), 10); len(got) != 10 {
		t.Errorf("SanitizeText did not truncate: %d", len(got))
	}
}

func TestSanitizeURL(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"https://example.com/a", "https://example.com/a"},
		{"http://example.com/", "http://example.com/"},
		{"javascript:alert(1)", ""},
		{"data:text/html,x", ""},
		{"ftp://example.com/", ""},
		{"/relative", ""},
		{"https://" + strings.Repeat("a", 600) + ".com/", ""},
	}
	for _, tc := range tests {
		if got := SanitizeURL(tc.in); got != tc.want {
			t.Errorf("SanitizeURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"198.18.0.1", false},
		{"240.0.0.1", false},
		{"0.0.0.0", false},
		{"::1", false},
		{"fe80::1", false},
		{"ff02::1", false},
		{"1.1.1.1", true},
		{"8.8.8.8", true},
		{"2606:4700:4700::1111", true},
	}
	for _, tc := range tests {
		if got := IsPublicIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("IsPublicIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}
