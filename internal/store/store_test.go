package store

import (
	"context"
	"errors"
	"path/filepath"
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
		t.Fatalf("unbekannter Schlüssel: %v", err)
	}

	// Sperre des Benutzers blockiert, Entsperren gibt frei.
	if err := s.SetUserDisabled(ctx, "u1", true, "admin@example.org", "Test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, keys.Hash(plain)); !errors.Is(err, ErrUserBlocked) {
		t.Fatalf("gesperrt: %v", err)
	}
	if err := s.SetUserDisabled(ctx, "u1", false, "", ""); err != nil {
		t.Fatal(err)
	}

	// Ablauf.
	*now = now.Add(49 * time.Hour)
	if _, err := s.Authenticate(ctx, keys.Hash(plain)); !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("abgelaufen: %v", err)
	}
	*now = now.Add(-49 * time.Hour)

	// Fremder Benutzer darf nicht widerrufen, Besitzer schon.
	if err := s.RevokeKey(ctx, id, "u2", "u2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("fremder Widerruf: %v", err)
	}
	if err := s.RevokeKey(ctx, id, "u1", "anna@example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, keys.Hash(plain)); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("widerrufen: %v", err)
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
		t.Fatalf("fremdes Löschen: %v", err)
	}
	if err := s.DeleteKey(ctx, id, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, keys.Hash(plain)); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("gelöschter Schlüssel: %v", err)
	}
	if _, err := s.GetKey(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetKey nach Löschen: %v", err)
	}
	if err := s.DeleteKey(ctx, id, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("doppelt gelöscht: %v", err)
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
		t.Fatalf("Listen: alle=%d eigene=%d suche=%d", len(all), len(mine), len(found))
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
		t.Fatalf("abgelaufene Sitzung: %v", err)
	}
}

// Parallele Anfragen dürfen das Limit nicht überschreiten und auch nicht mit
// "database is locked" scheitern.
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
			t.Errorf("unerwarteter Fehler: %v", err)
		}
	}
	if l, _ := s.ListKeys(ctx, KeyFilter{UserSub: "u"}); ok != max || len(l) != max {
		t.Fatalf("erstellt %d, in der DB %d, erwartet %d", ok, len(l), max)
	}
}

func TestCleanup(t *testing.T) {
	s, now := newStore(t)
	ctx := context.Background()
	s.UpsertUser(ctx, "u", "u@example.org", "U")
	s.CreateSession(ctx, []byte("alt"), Session{Sub: "u", Email: "u@example.org", CSRF: "c", ExpiresAt: now.Add(time.Minute)})
	s.CreateSession(ctx, []byte("neu"), Session{Sub: "u", Email: "u@example.org", CSRF: "c", ExpiresAt: now.Add(time.Hour)})
	s.Audit(ctx, "a", "alt", "u", "", "")
	*now = now.Add(48 * time.Hour)
	s.Audit(ctx, "a", "neu", "u", "", "")
	s.CreateSession(ctx, []byte("neu2"), Session{Sub: "u", Email: "u@example.org", CSRF: "c", ExpiresAt: now.Add(time.Hour)})

	if err := s.Cleanup(ctx, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var sessions int
	s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&sessions)
	if sessions != 1 {
		t.Errorf("%d Sitzungen übrig, erwartet 1", sessions)
	}
	if _, err := s.GetSession(ctx, []byte("neu2")); err != nil {
		t.Errorf("gültige Sitzung gelöscht: %v", err)
	}
	a, _ := s.ListAudit(ctx, 10)
	if len(a) != 1 || a[0].Action != "neu" {
		t.Fatalf("Protokoll nach Aufräumen: %+v", a)
	}
}
