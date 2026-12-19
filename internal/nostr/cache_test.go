package nostr

import (
	"fmt"
	"testing"
)

func TestProfileCacheIsBounded(t *testing.T) {
	f, err := NewFetcher([]string{"wss://nos.lol/"}, false, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxCachedProfiles+500; i++ {
		f.storeProfile(fmt.Sprintf("%064x", i), nil)
	}
	f.mu.Lock()
	n := len(f.profileCache)
	f.mu.Unlock()
	if n > MaxCachedProfiles {
		t.Fatalf("profile cache holds %d entries, cap is %d", n, MaxCachedProfiles)
	}
}

func TestRelayCacheIsBounded(t *testing.T) {
	f, err := NewFetcher([]string{"wss://nos.lol/"}, false, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxCachedRelayLists+500; i++ {
		f.storeRelayList(fmt.Sprintf("%064x", i), nil)
	}
	f.mu.Lock()
	n := len(f.relayCache)
	f.mu.Unlock()
	if n > MaxCachedRelayLists {
		t.Fatalf("relay cache holds %d entries, cap is %d", n, MaxCachedRelayLists)
	}
}
