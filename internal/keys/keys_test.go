package keys

import (
	"bytes"
	"strings"
	"testing"
)

func TestNew(t *testing.T) {
	plain, hash, display := New()
	if !LooksValid(plain) {
		t.Fatalf("generated key invalid: %q", plain)
	}
	if !bytes.Equal(hash, Hash(plain)) {
		t.Fatal("hash does not match the key")
	}
	if !strings.HasPrefix(plain, display) || len(display) != len(Prefix)+8 {
		t.Fatalf("wrong display prefix: %q", display)
	}
	other, _, _ := New()
	if other == plain {
		t.Fatal("two keys are equal")
	}
}

func TestLooksValid(t *testing.T) {
	plain, _, _ := New()
	for _, s := range []string{"", "wmk_", "sk-abc", plain + "a", strings.ToUpper(plain), plain[:len(plain)-1] + "1"} {
		if LooksValid(s) {
			t.Errorf("should be invalid: %q", s)
		}
	}
}
