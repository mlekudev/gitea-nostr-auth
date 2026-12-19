package oauth2

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

const (
	// MaxChallenges bounds outstanding login challenges so that an unauthenticated
	// client cannot grow the map without limit.
	MaxChallenges = 10000
	// MaxChallengesPerIP bounds how many of those one client address can hold.
	MaxChallengesPerIP = 100
	// MaxAuthCodes bounds outstanding authorization codes.
	MaxAuthCodes = 10000
	// MaxAccessTokens bounds live access tokens.
	MaxAccessTokens = 100000
	// AuthCodeTTL is how long a code can be redeemed.
	AuthCodeTTL = 10 * time.Minute
	// AccessTokenTTL is how long an access token is valid.
	AccessTokenTTL = 24 * time.Hour
)

// ErrCapacity is returned when a store map is full.
var ErrCapacity = errors.New("store capacity exceeded")

// AuthCode represents an OAuth2 authorization code
type AuthCode struct {
	Code                string
	ClientID            string
	RedirectURI         string
	Pubkey              string // Nostr public key (hex)
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	CreatedAt           time.Time
	ExpiresAt           time.Time
}

// ChallengeRequest is the input for CreateChallenge.
type ChallengeRequest struct {
	ClientIP            string
	ClientID            string
	State               string
	RedirectURI         string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
}

// Challenge represents a Nostr authentication challenge
type Challenge struct {
	Nonce               string
	ClientIP            string
	ClientID            string
	State               string
	RedirectURI         string
	NonceOIDC           string
	CodeChallenge       string
	CodeChallengeMethod string
	CreatedAt           time.Time
	ExpiresAt           time.Time
}

// AccessToken represents an issued access token
type AccessToken struct {
	Token     string
	Pubkey    string
	ClientID  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Store is the persistence interface for OAuth2 data.
type Store interface {
	CreateChallenge(req ChallengeRequest, ttl time.Duration) (*Challenge, error)
	// TakeChallenge returns the challenge and removes it in one step, so that a
	// nonce can only ever be used once even under concurrent requests.
	TakeChallenge(nonce string) (*Challenge, error)

	CreateAuthCode(clientID, redirectURI, pubkey, state, nonce, codeChallenge, codeChallengeMethod string) (*AuthCode, error)
	// TakeAuthCode returns the code and removes it in one step.
	TakeAuthCode(code string) (*AuthCode, error)

	CreateAccessToken(pubkey, clientID string) (*AccessToken, error)
	GetAccessToken(token string) (*AccessToken, error)
}

// MemoryStore is an in-memory implementation of Store
type MemoryStore struct {
	challenges     map[string]*Challenge
	challengePerIP map[string]int
	authCodes      map[string]*AuthCode
	accessTokens   map[string]*AccessToken
	mu             sync.Mutex
}

func NewMemoryStore() *MemoryStore {
	s := &MemoryStore{
		challenges:     make(map[string]*Challenge),
		challengePerIP: make(map[string]int),
		authCodes:      make(map[string]*AuthCode),
		accessTokens:   make(map[string]*AccessToken),
	}
	go s.cleanup()
	return s
}

func (s *MemoryStore) cleanup() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		s.mu.Lock()
		now := time.Now()
		for k, v := range s.challenges {
			if now.After(v.ExpiresAt) {
				delete(s.challenges, k)
				s.releaseChallengeIPLocked(v.ClientIP)
			}
		}
		for k, v := range s.authCodes {
			if now.After(v.ExpiresAt) {
				delete(s.authCodes, k)
			}
		}
		for k, v := range s.accessTokens {
			if now.After(v.ExpiresAt) {
				delete(s.accessTokens, k)
			}
		}
		s.mu.Unlock()
	}
}

func generateToken(length int) (string, error) {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *MemoryStore) CreateChallenge(req ChallengeRequest, ttl time.Duration) (*Challenge, error) {
	nonce, err := generateToken(32)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	challenge := &Challenge{
		Nonce:               nonce,
		ClientIP:            req.ClientIP,
		ClientID:            req.ClientID,
		State:               req.State,
		RedirectURI:         req.RedirectURI,
		NonceOIDC:           req.Nonce,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		CreatedAt:           now,
		ExpiresAt:           now.Add(ttl),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.challenges) >= MaxChallenges {
		return nil, ErrCapacity
	}
	if req.ClientIP != "" && s.challengePerIP[req.ClientIP] >= MaxChallengesPerIP {
		return nil, ErrCapacity
	}
	s.challenges[nonce] = challenge
	if req.ClientIP != "" {
		s.challengePerIP[req.ClientIP]++
	}
	return challenge, nil
}

func (s *MemoryStore) releaseChallengeIPLocked(ip string) {
	if ip == "" {
		return
	}
	if n := s.challengePerIP[ip]; n > 1 {
		s.challengePerIP[ip] = n - 1
		return
	}
	delete(s.challengePerIP, ip)
}

func (s *MemoryStore) TakeChallenge(nonce string) (*Challenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	challenge, ok := s.challenges[nonce]
	if !ok {
		return nil, nil
	}
	delete(s.challenges, nonce)
	s.releaseChallengeIPLocked(challenge.ClientIP)
	if time.Now().After(challenge.ExpiresAt) {
		return nil, nil
	}
	return challenge, nil
}

func (s *MemoryStore) CreateAuthCode(
	clientID, redirectURI, pubkey, state, nonce, codeChallenge, codeChallengeMethod string,
) (*AuthCode, error) {
	code, err := generateToken(32)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	authCode := &AuthCode{
		Code:                code,
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		Pubkey:              pubkey,
		State:               state,
		Nonce:               nonce,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		CreatedAt:           now,
		ExpiresAt:           now.Add(AuthCodeTTL),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.authCodes) >= MaxAuthCodes {
		return nil, ErrCapacity
	}
	s.authCodes[code] = authCode
	return authCode, nil
}

func (s *MemoryStore) TakeAuthCode(code string) (*AuthCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	authCode, ok := s.authCodes[code]
	if !ok {
		return nil, nil
	}
	delete(s.authCodes, code)
	if time.Now().After(authCode.ExpiresAt) {
		return nil, nil
	}
	return authCode, nil
}

func (s *MemoryStore) CreateAccessToken(pubkey, clientID string) (*AccessToken, error) {
	token, err := generateToken(32)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	accessToken := &AccessToken{
		Token:     token,
		Pubkey:    pubkey,
		ClientID:  clientID,
		CreatedAt: now,
		ExpiresAt: now.Add(AccessTokenTTL),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.accessTokens) >= MaxAccessTokens {
		return nil, ErrCapacity
	}
	s.accessTokens[token] = accessToken
	return accessToken, nil
}

func (s *MemoryStore) GetAccessToken(token string) (*AccessToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	accessToken, ok := s.accessTokens[token]
	if !ok {
		return nil, nil
	}
	if time.Now().After(accessToken.ExpiresAt) {
		delete(s.accessTokens, token)
		return nil, nil
	}
	return accessToken, nil
}
