package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Martj89/wingman-api-gateway/internal/keys"
)

func newStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	return s, &now
}

func addKey(t *testing.T, s *Store, sub string, exp *time.Time) (string, string) {
	t.Helper()
	plain, hash, display := keys.New()
	id := keys.ID()
	if err := s.CreateKey(context.Background(), NewKey{ID: id, UserSub: sub, Name: "test", Prefix: display, Hash: hash, CreatedBy: sub, ExpiresAt: exp}, 5); err != nil {
		t.Fatal(err)
	}
	return id, plain
}

func TestKeyLifecycle(t *testing.T) {
	ctx := context.Background()
	s, now := newStore(t)
	if err := s.UpsertUser(ctx, "u1", "anna@example.org", "Anna"); err != nil {
		t.Fatal(err)
	}
	exp := now.Add(48 * time.Hour)
	id, plain := addKey(t, s, "u1", &exp)

	o, err := s.Authenticate(ctx, keys.Hash(plain))
	if err != nil || o.Email != "anna@example.org" || o.KeyID != id {
		t.Fatalf("Authenticate: %+v %v", o, err)
	}
	if _, err := s.Authenticate(ctx, keys.Hash(plain+"x")); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("unknown key: %v", err)
	}

	// Blocking the user blocks the key, unblocking releases it.
	if err := s.SetUserDisabled(ctx, "u1", true, "admin@example.org", "Test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, keys.Hash(plain)); !errors.Is(err, ErrUserBlocked) {
		t.Fatalf("blocked: %v", err)
	}
	if err := s.SetUserDisabled(ctx, "u1", false, "", ""); err != nil {
		t.Fatal(err)
	}

	// Expiry.
	*now = now.Add(49 * time.Hour)
	if _, err := s.Authenticate(ctx, keys.Hash(plain)); !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("expired: %v", err)
	}
	*now = now.Add(-49 * time.Hour)

	// Another user may not revoke, the owner may.
	if err := s.RevokeKey(ctx, id, "u2", "u2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("fremder Widerruf: %v", err)
	}
	if err := s.RevokeKey(ctx, id, "u1", "anna@example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, keys.Hash(plain)); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("revoked: %v", err)
	}
	if err := s.RevokeKey(ctx, id, "", "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("doppelter Widerruf: %v", err)
	}
}

func TestDeleteKey(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	s.UpsertUser(ctx, "u1", "anna@example.org", "Anna")
	id, plain := addKey(t, s, "u1", nil)
	if err := s.DeleteKey(ctx, id, "u2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete by another user: %v", err)
	}
	if err := s.DeleteKey(ctx, id, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, keys.Hash(plain)); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("deleted key: %v", err)
	}
	if _, err := s.GetKey(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetKey after delete: %v", err)
	}
	if err := s.DeleteKey(ctx, id, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted twice: %v", err)
	}
}

func TestKeyLimitAndListing(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	s.UpsertUser(ctx, "u1", "anna@example.org", "Anna")
	s.UpsertUser(ctx, "u2", "ben@example.org", "Ben")
	for range 5 {
		addKey(t, s, "u1", nil)
	}
	_, _, display := keys.New()
	err := s.CreateKey(ctx, NewKey{ID: keys.ID(), UserSub: "u1", Name: "x", Prefix: display, Hash: keys.Hash("x"), CreatedBy: "u1"}, 5)
	if !errors.Is(err, ErrTooManyKeys) {
		t.Fatalf("Limit: %v", err)
	}
	addKey(t, s, "u2", nil)

	all, _ := s.ListKeys(ctx, KeyFilter{})
	mine, _ := s.ListKeys(ctx, KeyFilter{UserSub: "u2"})
	found, _ := s.ListKeys(ctx, KeyFilter{Query: "BEN@"})
	if len(all) != 6 || len(mine) != 1 || len(found) != 1 {
		t.Fatalf("lists: all=%d own=%d search=%d", len(all), len(mine), len(found))
	}
	n, err := s.RevokeAllKeys(ctx, "u1", "admin")
	if err != nil || n != 5 {
		t.Fatalf("RevokeAll: %d %v", n, err)
	}
	users, _ := s.UsersWithActiveKeys(ctx)
	if len(users) != 1 || users[0].Sub != "u2" {
		t.Fatalf("UsersWithActiveKeys: %+v", users)
	}
}

func TestSessions(t *testing.T) {
	ctx := context.Background()
	s, now := newStore(t)
	id := keys.Hash("sitzung")
	if err := s.CreateSession(ctx, id, Session{Sub: "u1", Email: "a@b.c", CanUse: true, CSRF: "c", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	se, err := s.GetSession(ctx, id)
	if err != nil || !se.CanUse || se.IsAdmin {
		t.Fatalf("GetSession: %+v %v", se, err)
	}
	*now = now.Add(2 * time.Hour)
	if _, err := s.GetSession(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session: %v", err)
	}
}

// Concurrent requests must neither exceed the limit nor fail with
// "database is locked".
func TestKeyLimitParallel(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	s.UpsertUser(ctx, "u", "u@example.org", "U")
	const n, max = 20, 3
	start := make(chan struct{})
	res := make(chan error, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, h, d := keys.New()
			<-start
			res <- s.CreateKey(ctx, NewKey{ID: keys.ID(), UserSub: "u", Name: "k", Prefix: d, Hash: h, CreatedBy: "u"}, max)
		}()
	}
	close(start)
	wg.Wait()
	close(res)
	ok := 0
	for err := range res {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, ErrTooManyKeys):
			t.Errorf("unexpected error: %v", err)
		}
	}
	if l, _ := s.ListKeys(ctx, KeyFilter{UserSub: "u"}); ok != max || len(l) != max {
		t.Fatalf("created %d, in DB %d, want %d", ok, len(l), max)
	}
}

func TestCleanup(t *testing.T) {
	s, now := newStore(t)
	ctx := context.Background()
	s.UpsertUser(ctx, "u", "u@example.org", "U")
	s.CreateSession(ctx, []byte("old"), Session{Sub: "u", Email: "u@example.org", CSRF: "c", ExpiresAt: now.Add(time.Minute)})
	s.CreateSession(ctx, []byte("new"), Session{Sub: "u", Email: "u@example.org", CSRF: "c", ExpiresAt: now.Add(time.Hour)})
	s.Audit(ctx, "a", "old", "u", "", "")
	*now = now.Add(48 * time.Hour)
	s.Audit(ctx, "a", "new", "u", "", "")
	s.CreateSession(ctx, []byte("new2"), Session{Sub: "u", Email: "u@example.org", CSRF: "c", ExpiresAt: now.Add(time.Hour)})

	if err := s.Cleanup(ctx, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var sessions int
	s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&sessions)
	if sessions != 1 {
		t.Errorf("%d sessions left, want 1", sessions)
	}
	if _, err := s.GetSession(ctx, []byte("new2")); err != nil {
		t.Errorf("valid session deleted: %v", err)
	}
	a, _ := s.ListAudit(ctx, 10)
	if len(a) != 1 || a[0].Action != "new" {
		t.Fatalf("audit after cleanup: %+v", a)
	}
}

// Texts written by earlier German versions are translated on open.
func TestTranslateGermanTexts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s.UpsertUser(ctx, "u1", "a@example.org", "A")
	s.UpsertUser(ctx, "u2", "b@example.org", "B")
	s.SetUserDisabled(ctx, "u1", true, "keycloak-sync", "Rolle access_wingman fehlt")
	s.SetUserDisabled(ctx, "u2", true, "admin@example.org", "vacation")
	for _, e := range [][2]string{
		{"Schlüssel erstellt", "opencode (wmk_abc, 90 Tage)"},
		{"Schlüssel erstellt", "ci (wmk_def, unbegrenzt)"},
		{"Schlüssel gelöscht (Admin)", "alt (wmk_ghi, war widerrufen)"},
		{"Alle Schlüssel widerrufen", "3 Schlüssel"},
		{"Benutzer gesperrt", "in Keycloak deaktiviert"},
		{"Benutzer entsperrt", "Zugriff in Keycloak wieder vorhanden"},
		{"Benutzer gesperrt", "Rolle access_wingman fehlt"},
	} {
		s.Audit(ctx, "x", e[0], "a@example.org", "", e[1])
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, _ := s.ListAudit(ctx, 10)
	var lines []string
	for i := len(got) - 1; i >= 0; i-- {
		lines = append(lines, got[i].Action+" | "+got[i].Detail)
	}
	want := []string{
		"Key created | opencode (wmk_abc, 90 days)",
		"Key created | ci (wmk_def, no expiry)",
		"Key deleted (admin) | alt (wmk_ghi, was revoked)",
		"All keys revoked | 3 keys",
		"User blocked | disabled in Keycloak",
		"User unblocked | access restored in Keycloak",
		"User blocked | role access_wingman missing",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit:\n%s", strings.Join(lines, "\n"))
	}
	if u, _ := s.GetUser(ctx, "u1"); u.DisabledReason != "role access_wingman missing" {
		t.Errorf("u1: %q", u.DisabledReason)
	}
	if u, _ := s.GetUser(ctx, "u2"); u.DisabledReason != "vacation" {
		t.Errorf("admin reason changed: %q", u.DisabledReason)
	}
}
