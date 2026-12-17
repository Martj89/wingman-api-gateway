// Package keys generates API keys and computes their hashes.
//
// A key has the form "wmk_" + 52 base32 characters (32 random bytes).
// Only the SHA-256 hash is stored; with 256 bits of randomness a slow
// password hash is not needed.
package keys

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"strings"
)

const Prefix = "wmk_"

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// New generates a new key and returns the plaintext, hash and display prefix.
func New() (plain string, hash []byte, display string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported systems
	}
	plain = Prefix + strings.ToLower(enc.EncodeToString(b))
	return plain, Hash(plain), Display(plain)
}

// Hash returns the SHA-256 hash of a key.
func Hash(plain string) []byte {
	h := sha256.Sum256([]byte(plain))
	return h[:]
}

// Display returns the recognizable start of a key, e.g. "wmk_abcd1234".
func Display(plain string) string {
	if len(plain) < len(Prefix)+8 {
		return plain
	}
	return plain[:len(Prefix)+8]
}

// LooksValid only checks the format, not whether the key exists.
func LooksValid(s string) bool {
	if !strings.HasPrefix(s, Prefix) || len(s) != len(Prefix)+52 {
		return false
	}
	for _, r := range s[len(Prefix):] {
		if !(r >= 'a' && r <= 'z' || r >= '2' && r <= '7') {
			return false
		}
	}
	return true
}

// ID generates a short random identifier (e.g. for key IDs).
func ID() string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToLower(enc.EncodeToString(b))
}

// Token generates a random URL-safe token (for sessions, CSRF, OIDC state).
func Token() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToLower(enc.EncodeToString(b))
}
