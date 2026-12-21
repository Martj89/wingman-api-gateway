// Package store keeps users, API keys, sessions and the audit log in SQLite.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNotFound = errors.New("not found")

type Store struct {
	db  *sql.DB
	now func() time.Time
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
	sub             TEXT PRIMARY KEY,
	email           TEXT NOT NULL,
	name            TEXT NOT NULL DEFAULT '',
	created_at      INTEGER NOT NULL,
	last_login_at   INTEGER,
	disabled_at     INTEGER,
	disabled_by     TEXT NOT NULL DEFAULT '',
	disabled_reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS api_keys (
	id           TEXT PRIMARY KEY,
	user_sub     TEXT NOT NULL REFERENCES users(sub),
	name         TEXT NOT NULL,
	prefix       TEXT NOT NULL,
	hash         BLOB NOT NULL UNIQUE,
	created_at   INTEGER NOT NULL,
	created_by   TEXT NOT NULL,
	expires_at   INTEGER,
	last_used_at INTEGER,
	revoked_at   INTEGER,
	revoked_by   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS api_keys_user ON api_keys(user_sub);
CREATE TABLE IF NOT EXISTS sessions (
	id_hash    BLOB PRIMARY KEY,
	sub        TEXT NOT NULL,
	email      TEXT NOT NULL,
	name       TEXT NOT NULL,
	can_use    INTEGER NOT NULL,
	is_admin   INTEGER NOT NULL,
	csrf       TEXT NOT NULL,
	id_token   TEXT NOT NULL DEFAULT '',
	flash      TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	at          INTEGER NOT NULL,
	actor       TEXT NOT NULL,
	action      TEXT NOT NULL,
	target_user TEXT NOT NULL DEFAULT '',
	key_id      TEXT NOT NULL DEFAULT '',
	detail      TEXT NOT NULL DEFAULT ''
);
`

// Open opens (and creates if needed) the database.
func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, now: time.Now}, nil
}

// migrations are applied in order, each exactly once. The database remembers
// how many have run in PRAGMA user_version. Never change or reorder an entry
// that has been released: append a new one instead.
var migrations = []string{
	schema, // 1: initial schema (IF NOT EXISTS, so it also adopts databases created before versioning)
}

// migrate brings the database to the latest version. Everything runs in one
// transaction (BEGIN IMMEDIATE via _txlock), so a failed migration changes
// nothing and concurrent starts cannot apply a step twice.
func migrate(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("migrate: read version: %w", err)
	}
	if version > len(migrations) {
		return fmt.Errorf("migrate: database version %d is newer than this program (%d)", version, len(migrations))
	}
	for i := version; i < len(migrations); i++ {
		if _, err := tx.Exec(migrations[i]); err != nil {
			return fmt.Errorf("migrate: step %d: %w", i+1, err)
		}
	}
	if version == len(migrations) {
		return nil
	}
	// PRAGMA takes no bind parameters; len(migrations) is a plain int.
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(migrations))); err != nil {
		return fmt.Errorf("migrate: write version: %w", err)
	}
	return tx.Commit()
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// ---------- Users ----------

type User struct {
	Sub            string
	Email          string
	Name           string
	CreatedAt      time.Time
	LastLoginAt    *time.Time
	DisabledAt     *time.Time
	DisabledBy     string
	DisabledReason string
	ActiveKeys     int
	LastUsedAt     *time.Time
}

func (u *User) Disabled() bool { return u.DisabledAt != nil }

// UpsertUser creates a user or updates email, name and last login.
func (s *Store) UpsertUser(ctx context.Context, sub, email, name string) error {
	now := s.now().Unix()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO users (sub, email, name, created_at, last_login_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(sub) DO UPDATE SET email = excluded.email, name = excluded.name, last_login_at = excluded.last_login_at`,
		sub, email, name, now, now)
	return err
}

const userCols = `u.sub, u.email, u.name, u.created_at, u.last_login_at, u.disabled_at, u.disabled_by, u.disabled_reason,
	(SELECT COUNT(*) FROM api_keys k WHERE k.user_sub = u.sub AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > ?)),
	(SELECT MAX(k.last_used_at) FROM api_keys k WHERE k.user_sub = u.sub)`

func scanUser(sc interface{ Scan(...any) error }) (*User, error) {
	var u User
	var created int64
	var lastLogin, disabled, lastUsed sql.NullInt64
	if err := sc.Scan(&u.Sub, &u.Email, &u.Name, &created, &lastLogin, &disabled, &u.DisabledBy, &u.DisabledReason, &u.ActiveKeys, &lastUsed); err != nil {
		return nil, err
	}
	u.CreatedAt = time.Unix(created, 0)
	u.LastLoginAt = tptr(lastLogin)
	u.DisabledAt = tptr(disabled)
	u.LastUsedAt = tptr(lastUsed)
	return &u, nil
}

func (s *Store) GetUser(ctx context.Context, sub string) (*User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users u WHERE u.sub = ?`, s.now().Unix(), sub)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users u ORDER BY lower(u.email)`, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// UsersWithActiveKeys returns the users that have at least one valid key.
func (s *Store) UsersWithActiveKeys(ctx context.Context) ([]*User, error) {
	users, err := s.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := users[:0]
	for _, u := range users {
		if u.ActiveKeys > 0 {
			out = append(out, u)
		}
	}
	return out, nil
}

// SetUserDisabled blocks or unblocks a user. Blocked users can neither use nor
// create keys; their keys are kept, though.
// SetUserDisabled blocks or unblocks a user. Blocking also ends all of the
// user's UI sessions, so a blocked admin cannot keep using the admin API.
func (s *Store) SetUserDisabled(ctx context.Context, sub string, disabled bool, by, reason string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var res sql.Result
	if disabled {
		res, err = tx.ExecContext(ctx, `UPDATE users SET disabled_at = ?, disabled_by = ?, disabled_reason = ? WHERE sub = ?`,
			s.now().Unix(), by, reason, sub)
	} else {
		res, err = tx.ExecContext(ctx, `UPDATE users SET disabled_at = NULL, disabled_by = '', disabled_reason = '' WHERE sub = ?`, sub)
	}
	if err != nil {
		return err
	}
	if err := mustAffect(res); err != nil {
		return err
	}
	if disabled {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE sub = ?`, sub); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---------- Keys ----------

type Key struct {
	ID         string
	UserSub    string
	UserEmail  string
	UserName   string
	Name       string
	Prefix     string
	CreatedAt  time.Time
	CreatedBy  string
	ExpiresAt  *time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	RevokedBy  string
}

// Status returns "active", "expired" or "revoked".
func (k *Key) Status(now time.Time) string {
	switch {
	case k.RevokedAt != nil:
		return "revoked"
	case k.ExpiresAt != nil && !k.ExpiresAt.After(now):
		return "expired"
	default:
		return "active"
	}
}

func (k *Key) Active(now time.Time) bool { return k.Status(now) == "active" }

type NewKey struct {
	ID        string
	UserSub   string
	Name      string
	Prefix    string
	Hash      []byte
	CreatedBy string
	ExpiresAt *time.Time
}

var ErrTooManyKeys = errors.New("too many active keys")

// CreateKey creates a key if the user has fewer than max active keys.
func (s *Store) CreateKey(ctx context.Context, k NewKey, max int) error {
	// _txlock=immediate (see Open): the transaction takes the write lock
	// right at the start. Concurrent requests then wait (busy_timeout)
	// instead of failing with "database is locked", and count the current state.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := s.now().Unix()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_keys WHERE user_sub = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
		k.UserSub, now).Scan(&n); err != nil {
		return err
	}
	if n >= max {
		return ErrTooManyKeys
	}
	var exp any
	if k.ExpiresAt != nil {
		exp = k.ExpiresAt.Unix()
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO api_keys (id, user_sub, name, prefix, hash, created_at, created_by, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ID, k.UserSub, k.Name, k.Prefix, k.Hash, now, k.CreatedBy, exp); err != nil {
		return err
	}
	return tx.Commit()
}

const keyCols = `k.id, k.user_sub, u.email, u.name, k.name, k.prefix, k.created_at, k.created_by, k.expires_at, k.last_used_at, k.revoked_at, k.revoked_by`

func scanKey(sc interface{ Scan(...any) error }) (*Key, error) {
	var k Key
	var created int64
	var exp, used, rev sql.NullInt64
	if err := sc.Scan(&k.ID, &k.UserSub, &k.UserEmail, &k.UserName, &k.Name, &k.Prefix, &created, &k.CreatedBy, &exp, &used, &rev, &k.RevokedBy); err != nil {
		return nil, err
	}
	k.CreatedAt = time.Unix(created, 0)
	k.ExpiresAt, k.LastUsedAt, k.RevokedAt = tptr(exp), tptr(used), tptr(rev)
	return &k, nil
}

type KeyFilter struct {
	UserSub       string // only keys of this user
	Query         string // search in email, name, key name, prefix
	IncludeClosed bool   // also revoked and expired ones
	Limit         int
}

func (s *Store) ListKeys(ctx context.Context, f KeyFilter) ([]*Key, error) {
	var where []string
	var args []any
	if f.UserSub != "" {
		where = append(where, "k.user_sub = ?")
		args = append(args, f.UserSub)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(q)) + "%"
		where = append(where, `(lower(u.email) LIKE ? ESCAPE '\' OR lower(u.name) LIKE ? ESCAPE '\' OR lower(k.name) LIKE ? ESCAPE '\' OR k.prefix LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like)
	}
	if !f.IncludeClosed {
		where = append(where, "k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > ?)")
		args = append(args, s.now().Unix())
	}
	q := `SELECT ` + keyCols + ` FROM api_keys k JOIN users u ON u.sub = k.user_sub`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY k.created_at DESC"
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", f.Limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Key
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) GetKey(ctx context.Context, id string) (*Key, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+keyCols+` FROM api_keys k JOIN users u ON u.sub = k.user_sub WHERE k.id = ?`, id)
	k, err := scanKey(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return k, err
}

// RevokeKey revokes a key. If ownerSub is set, only if the key belongs to that user.
func (s *Store) RevokeKey(ctx context.Context, id, ownerSub, by string) error {
	q := `UPDATE api_keys SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL`
	args := []any{s.now().Unix(), by, id}
	if ownerSub != "" {
		q += " AND user_sub = ?"
		args = append(args, ownerSub)
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	return mustAffect(res)
}

// DeleteKey deletes a key permanently. If ownerSub is set, only if the key belongs to that user.
func (s *Store) DeleteKey(ctx context.Context, id, ownerSub string) error {
	q := `DELETE FROM api_keys WHERE id = ?`
	args := []any{id}
	if ownerSub != "" {
		q += " AND user_sub = ?"
		args = append(args, ownerSub)
	}
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	return mustAffect(res)
}

// RevokeAllKeys revokes all active keys of a user and returns the count.
func (s *Store) RevokeAllKeys(ctx context.Context, sub, by string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE api_keys SET revoked_at = ?, revoked_by = ? WHERE user_sub = ? AND revoked_at IS NULL`,
		s.now().Unix(), by, sub)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// KeyOwner is the result of a key check.
type KeyOwner struct {
	KeyID string
	Sub   string
	Email string
	Name  string
}

var (
	ErrKeyInvalid  = errors.New("invalid key")
	ErrKeyExpired  = errors.New("key expired")
	ErrKeyRevoked  = errors.New("key revoked")
	ErrUserBlocked = errors.New("user blocked")
)

// Authenticate checks a key hash and returns the owner.
func (s *Store) Authenticate(ctx context.Context, hash []byte) (*KeyOwner, error) {
	var o KeyOwner
	var exp, rev, dis sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT k.id, u.sub, u.email, u.name, k.expires_at, k.revoked_at, u.disabled_at
		FROM api_keys k JOIN users u ON u.sub = k.user_sub WHERE k.hash = ?`, hash).
		Scan(&o.KeyID, &o.Sub, &o.Email, &o.Name, &exp, &rev, &dis)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, ErrKeyInvalid
	case err != nil:
		return nil, err
	case rev.Valid:
		return nil, ErrKeyRevoked
	case exp.Valid && exp.Int64 <= s.now().Unix():
		return nil, ErrKeyExpired
	case dis.Valid:
		return nil, ErrUserBlocked
	}
	return &o, nil
}

func (s *Store) TouchKey(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE api_keys SET last_used_at = ? WHERE id = ?`, at.Unix(), id)
	return err
}

// ---------- Sessions ----------

type Session struct {
	Sub       string
	Email     string
	Name      string
	CanUse    bool
	IsAdmin   bool
	CSRF      string
	IDToken   string
	ExpiresAt time.Time
}

func (s *Store) CreateSession(ctx context.Context, idHash []byte, se Session) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (id_hash, sub, email, name, can_use, is_admin, csrf, id_token, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		idHash, se.Sub, se.Email, se.Name, se.CanUse, se.IsAdmin, se.CSRF, se.IDToken, s.now().Unix(), se.ExpiresAt.Unix())
	return err
}

func (s *Store) GetSession(ctx context.Context, idHash []byte) (*Session, error) {
	var se Session
	var exp int64
	err := s.db.QueryRowContext(ctx, `SELECT sub, email, name, can_use, is_admin, csrf, id_token, expires_at FROM sessions WHERE id_hash = ? AND expires_at > ?`,
		idHash, s.now().Unix()).Scan(&se.Sub, &se.Email, &se.Name, &se.CanUse, &se.IsAdmin, &se.CSRF, &se.IDToken, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	se.ExpiresAt = time.Unix(exp, 0)
	return &se, err
}

func (s *Store) DeleteSession(ctx context.Context, idHash []byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

// DeleteUserSessions ends all UI sessions of a user and returns how many.
func (s *Store) DeleteUserSessions(ctx context.Context, sub string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE sub = ?`, sub)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AdminSession is a user with at least one live session that has admin rights.
type AdminSession struct {
	Sub   string
	Email string
}

// AdminSessions lists the users with live admin sessions.
func (s *Store) AdminSessions(ctx context.Context) ([]AdminSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT sub, MAX(email) FROM sessions WHERE is_admin = 1 AND expires_at > ? GROUP BY sub ORDER BY sub`, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminSession
	for rows.Next() {
		var a AdminSession
		if err := rows.Scan(&a.Sub, &a.Email); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Cleanup deletes expired sessions and audit entries older than keepAudit.
func (s *Store) Cleanup(ctx context.Context, keepAudit time.Duration) error {
	now := s.now()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now.Unix()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM audit WHERE at < ?`, now.Add(-keepAudit).Unix())
	return err
}

// ---------- Audit log ----------

type AuditEntry struct {
	At         time.Time
	Actor      string
	Action     string
	TargetUser string
	KeyID      string
	Detail     string
}

func (s *Store) Audit(ctx context.Context, actor, action, targetUser, keyID, detail string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit (at, actor, action, target_user, key_id, detail) VALUES (?, ?, ?, ?, ?, ?)`,
		s.now().Unix(), actor, action, targetUser, keyID, detail)
	return err
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]*AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT at, actor, action, target_user, key_id, detail FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&at, &e.Actor, &e.Action, &e.TargetUser, &e.KeyID, &e.Detail); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		out = append(out, &e)
	}
	return out, rows.Err()
}

// ---------- Helpers ----------

func tptr(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := time.Unix(n.Int64, 0)
	return &t
}

func mustAffect(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
