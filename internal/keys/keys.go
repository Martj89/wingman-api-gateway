// Package keys erzeugt API-Schlüssel und berechnet ihre Hashes.
//
// Ein Schlüssel hat die Form "wmk_" + 52 Zeichen Base32 (32 Zufallsbytes).
// Gespeichert wird nur der SHA-256-Hash; bei 256 Bit Zufall ist ein langsamer
// Passwort-Hash nicht nötig.
package keys

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"strings"
)

const Prefix = "wmk_"

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// New erzeugt einen neuen Schlüssel und liefert Klartext, Hash und Anzeige-Präfix.
func New() (plain string, hash []byte, display string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand schlägt auf unterstützten Systemen nicht fehl
	}
	plain = Prefix + strings.ToLower(enc.EncodeToString(b))
	return plain, Hash(plain), Display(plain)
}

// Hash liefert den SHA-256-Hash eines Schlüssels.
func Hash(plain string) []byte {
	h := sha256.Sum256([]byte(plain))
	return h[:]
}

// Display liefert den erkennbaren Anfang eines Schlüssels, z. B. "wmk_abcd1234".
func Display(plain string) string {
	if len(plain) < len(Prefix)+8 {
		return plain
	}
	return plain[:len(Prefix)+8]
}

// LooksValid prüft nur die Form, nicht ob der Schlüssel existiert.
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

// ID erzeugt eine kurze, zufällige Kennung (z. B. für Schlüssel-IDs).
func ID() string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToLower(enc.EncodeToString(b))
}

// Token erzeugt ein zufälliges URL-sicheres Token (für Sitzungen, CSRF, OIDC-State).
func Token() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToLower(enc.EncodeToString(b))
}
