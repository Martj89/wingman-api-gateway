package store

import (
	"context"
	"errors"
	"fmt"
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

func userVersion(t *testing.T, s *Store) int {
	t.Helper()
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestMigrate(t *testing.T) {
	ctx := context.Background()

	t.Run("fresh database gets the latest version", func(t *testing.T) {
		s, err := Open(filepath.Join(t.TempDir(), "new.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if v := userVersion(t, s); v != len(migrations) {
			t.Fatalf("version %d, want %d", v, len(migrations))
		}
	})

	t.Run("database from before versioning is adopted and keeps its data", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "old.db")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		s.UpsertUser(ctx, "u1", "a@example.org", "A")
		s.db.Exec("PRAGMA user_version = 0")
		s.Close()

		s, err = Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if v := userVersion(t, s); v != len(migrations) {
			t.Fatalf("version %d, want %d", v, len(migrations))
		}
		if u, err := s.GetUser(ctx, "u1"); err != nil || u.Email != "a@example.org" {
			t.Fatalf("user lost: %+v %v", u, err)
		}
	})

	t.Run("each step runs once and failures change nothing", func(t *testing.T) {
		saved := migrations
		defer func() { migrations = saved }()
		path := filepath.Join(t.TempDir(), "steps.db")

		migrations = append(append([]string{}, saved...), "CREATE TABLE extra (n INTEGER); INSERT INTO extra VALUES (1);")
		for range 2 {
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			var n int
			s.db.QueryRow("SELECT count(*) FROM extra").Scan(&n)
			s.Close()
			if n != 1 {
				t.Fatalf("step ran %d times", n)
			}
		}

		migrations = append(migrations, "INSERT INTO extra VALUES (2); SELECT * FROM missing_table;")
		if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "step 3") {
			t.Fatalf("broken step: %v", err)
		}
		migrations = migrations[:2]
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		var n int
		s.db.QueryRow("SELECT count(*) FROM extra").Scan(&n)
		if n != 1 || userVersion(t, s) != 2 {
			t.Fatalf("failed step left rows=%d version=%d", n, userVersion(t, s))
		}
	})

	t.Run("newer database is refused", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "future.db")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		s.db.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(migrations)+1))
		s.Close()
		if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "newer") {
			t.Fatalf("newer database: %v", err)
		}
	})
}

func TestBlockingEndsSessions(t *testing.T) {
	ctx := context.Background()
	s, now := newStore(t)
	s.UpsertUser(ctx, "u1", "a@example.org", "A")
	s.UpsertUser(ctx, "u2", "b@example.org", "B")
	for i, se := range []Session{
		{Sub: "u1", Email: "a@example.org", IsAdmin: true},
		{Sub: "u1", Email: "a@example.org", IsAdmin: true},
		{Sub: "u2", Email: "b@example.org", IsAdmin: true},
	} {
		se.CSRF, se.ExpiresAt = "c", now.Add(time.Hour)
		if err := s.CreateSession(ctx, keys.Hash(fmt.Sprint("s", i)), se); err != nil {
			t.Fatal(err)
		}
	}
	if a, err := s.AdminSessions(ctx); err != nil || len(a) != 2 || a[0].Sub != "u1" || a[0].Email != "a@example.org" {
		t.Fatalf("AdminSessions: %+v %v", a, err)
	}
	if err := s.SetUserDisabled(ctx, "u1", true, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	for i, want := range []error{ErrNotFound, ErrNotFound, nil} {
		if _, err := s.GetSession(ctx, keys.Hash(fmt.Sprint("s", i))); !errors.Is(err, want) {
			t.Errorf("session %d: %v, want %v", i, err, want)
		}
	}
	if n, err := s.DeleteUserSessions(ctx, "u2"); n != 1 || err != nil {
		t.Errorf("DeleteUserSessions: %d %v", n, err)
	}
	if err := s.SetUserDisabled(ctx, "nobody", true, "admin", "test"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
}
