package keys

import (
	"bytes"
	"strings"
	"testing"
)

func TestNew(t *testing.T) {
	plain, hash, display := New()
	if !LooksValid(plain) {
		t.Fatalf("erzeugter Schlüssel ungültig: %q", plain)
	}
	if !bytes.Equal(hash, Hash(plain)) {
		t.Fatal("Hash passt nicht zum Schlüssel")
	}
	if !strings.HasPrefix(plain, display) || len(display) != len(Prefix)+8 {
		t.Fatalf("Anzeige-Präfix falsch: %q", display)
	}
	other, _, _ := New()
	if other == plain {
		t.Fatal("zwei Schlüssel sind gleich")
	}
}

func TestLooksValid(t *testing.T) {
	plain, _, _ := New()
	for _, s := range []string{"", "wmk_", "sk-abc", plain + "a", strings.ToUpper(plain), plain[:len(plain)-1] + "1"} {
		if LooksValid(s) {
			t.Errorf("sollte ungültig sein: %q", s)
		}
	}
}
