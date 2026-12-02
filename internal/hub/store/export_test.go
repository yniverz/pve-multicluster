package store

import "testing"

// RawSecretForTest returns the stored (encrypted) secret column of the only
// credential row.
func RawSecretForTest(t *testing.T, s *Store) []byte {
	t.Helper()
	var raw []byte
	if err := s.db.QueryRow(`SELECT secret FROM credentials`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}
