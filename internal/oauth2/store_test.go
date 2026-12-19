package oauth2

import (
	"errors"
	"testing"
	"time"
)

func TestTakeChallengeIsSingleUse(t *testing.T) {
	s := NewMemoryStore()
	ch, err := s.CreateChallenge(ChallengeRequest{ClientID: "gitea", RedirectURI: "https://gitea.example.com/cb"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.TakeChallenge(ch.Nonce)
	if err != nil || got == nil || got.Nonce != ch.Nonce {
		t.Fatalf("first take = %v, %v", got, err)
	}
	again, err := s.TakeChallenge(ch.Nonce)
	if err != nil || again != nil {
		t.Fatalf("second take returned a challenge: %v, %v", again, err)
	}
}

func TestTakeChallengeExpired(t *testing.T) {
	s := NewMemoryStore()
	ch, err := s.CreateChallenge(ChallengeRequest{ClientID: "gitea"}, -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.TakeChallenge(ch.Nonce)
	if err != nil || got != nil {
		t.Fatalf("expired challenge returned: %v, %v", got, err)
	}
}

func TestChallengeCapacity(t *testing.T) {
	s := NewMemoryStore()
	for i := 0; i < MaxChallenges; i++ {
		if _, err := s.CreateChallenge(ChallengeRequest{ClientID: "gitea"}, time.Minute); err != nil {
			t.Fatalf("challenge %d: %v", i, err)
		}
	}
	if _, err := s.CreateChallenge(ChallengeRequest{ClientID: "gitea"}, time.Minute); !errors.Is(err, ErrCapacity) {
		t.Fatalf("want ErrCapacity, got %v", err)
	}
}

func TestTakeAuthCodeIsSingleUseAndKeepsPKCE(t *testing.T) {
	s := NewMemoryStore()
	code, err := s.CreateAuthCode("gitea", "https://gitea.example.com/cb", "pubkey", "state", "nonce", "challenge", "S256")
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.TakeAuthCode(code.Code)
	if err != nil || got == nil {
		t.Fatalf("first take = %v, %v", got, err)
	}
	if got.CodeChallenge != "challenge" || got.CodeChallengeMethod != "S256" || got.Nonce != "nonce" {
		t.Errorf("PKCE/nonce not preserved: %+v", got)
	}
	again, err := s.TakeAuthCode(code.Code)
	if err != nil || again != nil {
		t.Fatalf("second take returned a code: %v, %v", again, err)
	}
}

func TestAccessTokenExpiry(t *testing.T) {
	s := NewMemoryStore()
	tok, err := s.CreateAccessToken("pubkey", "gitea")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetAccessToken(tok.Token); err != nil || got == nil {
		t.Fatalf("live token not returned: %v, %v", got, err)
	}
	tok.ExpiresAt = time.Now().Add(-time.Second)
	if got, err := s.GetAccessToken(tok.Token); err != nil || got != nil {
		t.Fatalf("expired token returned: %v, %v", got, err)
	}
}

func TestTokenLength(t *testing.T) {
	s := NewMemoryStore()
	ch, err := s.CreateChallenge(ChallengeRequest{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.Nonce) != 64 {
		t.Errorf("challenge nonce length = %d, want 64 hex chars", len(ch.Nonce))
	}
	code, err := s.CreateAuthCode("c", "r", "p", "s", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(code.Code) != 64 {
		t.Errorf("code length = %d, want 64 hex chars", len(code.Code))
	}
	tok, err := s.CreateAccessToken("p", "c")
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Token) != 64 {
		t.Errorf("access token length = %d, want 64 hex chars", len(tok.Token))
	}
}

func TestChallengePerIPCap(t *testing.T) {
	s := NewMemoryStore()
	const ip = "203.0.113.7"
	var first *Challenge
	for i := 0; i < MaxChallengesPerIP; i++ {
		ch, err := s.CreateChallenge(ChallengeRequest{ClientID: "gitea", ClientIP: ip}, time.Minute)
		if err != nil {
			t.Fatalf("challenge %d: %v", i, err)
		}
		if first == nil {
			first = ch
		}
	}
	if _, err := s.CreateChallenge(ChallengeRequest{ClientID: "gitea", ClientIP: ip}, time.Minute); !errors.Is(err, ErrCapacity) {
		t.Fatalf("cap not enforced: %v", err)
	}
	if _, err := s.CreateChallenge(ChallengeRequest{ClientID: "gitea", ClientIP: "203.0.113.8"}, time.Minute); err != nil {
		t.Fatalf("one address exhausted another: %v", err)
	}
	if _, err := s.TakeChallenge(first.Nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateChallenge(ChallengeRequest{ClientID: "gitea", ClientIP: ip}, time.Minute); err != nil {
		t.Fatalf("slot not released: %v", err)
	}
}

func TestAccessTokenLifetime(t *testing.T) {
	s := NewMemoryStore()
	tok, err := s.CreateAccessToken("pubkey", "gitea")
	if err != nil {
		t.Fatal(err)
	}
	d := tok.ExpiresAt.Sub(tok.CreatedAt)
	if d != AccessTokenTTL {
		t.Fatalf("lifetime = %s, want %s", d, AccessTokenTTL)
	}
	if d > 2*time.Hour {
		t.Fatalf("access tokens live %s, which is longer than the documented ceiling", d)
	}
}
