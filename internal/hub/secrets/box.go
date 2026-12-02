// Package secrets encrypts values at rest with AES-256-GCM.
//
// The key comes from PVEMC_SECRET_KEY (base64, 32 bytes) or from a key
// file in the data directory that is generated on first start.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

// KeySize is the AES-256 key length in bytes.
const KeySize = 32

// formatV1 prefixes every sealed value so the format can change later.
const formatV1 byte = 1

// ErrDecrypt is returned when a value cannot be opened (wrong key, wrong
// context or tampered data).
var ErrDecrypt = errors.New("secrets: cannot decrypt value")

// Box seals and opens values with one key.
type Box struct {
	aead cipher.AEAD
}

// NewBox returns a Box for a 32-byte key.
func NewBox(key []byte) (*Box, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("secrets: key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal encrypts plaintext. context is authenticated but not stored; Open must
// be given the same context. Use it to bind a value to its row (for example
// "credential:<user>:<cluster>") so ciphertexts cannot be swapped between rows.
func (b *Box) Seal(plaintext []byte, context string) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+len(nonce)+len(plaintext)+b.aead.Overhead())
	out = append(out, formatV1)
	out = append(out, nonce...)
	return b.aead.Seal(out, nonce, plaintext, []byte(context)), nil
}

// Open decrypts a value produced by Seal with the same context.
func (b *Box) Open(sealed []byte, context string) ([]byte, error) {
	ns := b.aead.NonceSize()
	if len(sealed) < 1+ns+b.aead.Overhead() || sealed[0] != formatV1 {
		return nil, ErrDecrypt
	}
	nonce := sealed[1 : 1+ns]
	pt, err := b.aead.Open(nil, nonce, sealed[1+ns:], []byte(context))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}
