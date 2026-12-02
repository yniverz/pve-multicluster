package auth

import "sync"

// SetupToken is the one-time token that authorises creating the first admin.
// It exists only while no hub user exists and is printed to the log.
type SetupToken struct {
	mu    sync.Mutex
	token string
}

// NewSetupToken generates a fresh token.
func NewSetupToken() *SetupToken {
	return &SetupToken{token: RandomToken(24)}
}

// Value returns the token for logging, or "" once consumed.
func (s *SetupToken) Value() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.token
}

// Check reports whether candidate is the (unconsumed) token.
func (s *SetupToken) Check(candidate string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return TokenEqual(s.token, candidate)
}

// Consume invalidates the token.
func (s *SetupToken) Consume() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token = ""
}
