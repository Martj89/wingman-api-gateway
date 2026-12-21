package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Martj89/wingman-api-gateway/internal/keys"
	"github.com/Martj89/wingman-api-gateway/internal/store"
)

// ---------- JSON shapes ----------

type keyJSON struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Status     string     `json:"status"`
	UserSub    string     `json:"userSub"`
	UserEmail  string     `json:"userEmail"`
	UserName   string     `json:"userName"`
	CreatedAt  time.Time  `json:"createdAt"`
	CreatedBy  string     `json:"createdBy"`
	ExpiresAt  *time.Time `json:"expiresAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	RevokedAt  *time.Time `json:"revokedAt"`
	RevokedBy  string     `json:"revokedBy"`
}

func toKeyJSON(k *store.Key, now time.Time) keyJSON {
	return keyJSON{ID: k.ID, Name: k.Name, Prefix: k.Prefix, Status: k.Status(now), UserSub: k.UserSub, UserEmail: k.UserEmail,
		UserName: k.UserName, CreatedAt: k.CreatedAt, CreatedBy: k.CreatedBy, ExpiresAt: k.ExpiresAt, LastUsedAt: k.LastUsedAt,
		RevokedAt: k.RevokedAt, RevokedBy: k.RevokedBy}
}

func toKeysJSON(list []*store.Key) []keyJSON {
	now := time.Now()
	out := make([]keyJSON, 0, len(list))
	for _, k := range list {
		out = append(out, toKeyJSON(k, now))
	}
	return out
}

type userJSON struct {
	Sub            string     `json:"sub"`
	Email          string     `json:"email"`
	Name           string     `json:"name"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastLoginAt    *time.Time `json:"lastLoginAt"`
	LastUsedAt     *time.Time `json:"lastUsedAt"`
	ActiveKeys     int        `json:"activeKeys"`
	Disabled       bool       `json:"disabled"`
	DisabledAt     *time.Time `json:"disabledAt"`
	DisabledBy     string     `json:"disabledBy"`
	DisabledReason string     `json:"disabledReason"`
}

func toUserJSON(u *store.User) userJSON {
	return userJSON{Sub: u.Sub, Email: u.Email, Name: u.Name, CreatedAt: u.CreatedAt, LastLoginAt: u.LastLoginAt, LastUsedAt: u.LastUsedAt,
		ActiveKeys: u.ActiveKeys, Disabled: u.Disabled(), DisabledAt: u.DisabledAt, DisabledBy: u.DisabledBy, DisabledReason: u.DisabledReason}
}

// ---------- own account and own keys ----------

func (s *Server) apiMe(w http.ResponseWriter, r *http.Request, se *store.Session) {
	u, err := s.st.GetUser(r.Context(), se.Sub)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"email": se.Email, "name": se.Name, "canUse": se.CanUse, "isAdmin": se.IsAdmin && !u.Disabled(), "csrf": se.CSRF,
		"disabled": u.Disabled(), "disabledReason": u.DisabledReason,
		"accessRole": s.cfg.AccessRole, "adminRole": s.cfg.AdminRole,
		"apiBase": s.cfg.PublicURL.String() + "/v1", "dayOptions": s.cfg.KeyDayOptions(),
		"defaultDays": s.cfg.DefaultKeyDays, "maxKeys": s.cfg.MaxKeysPerUser, "chatUrl": s.cfg.ChatURL,
	})
}

func (s *Server) apiListOwn(w http.ResponseWriter, r *http.Request, se *store.Session) {
	list, err := s.st.ListKeys(r.Context(), store.KeyFilter{UserSub: se.Sub, IncludeClosed: true, Limit: 200})
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toKeysJSON(list))
}

func (s *Server) apiCreateKey(w http.ResponseWriter, r *http.Request, se *store.Session) {
	var in struct {
		Name string `json:"name"`
		Days int    `json:"days"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !se.CanUse {
		apiError(w, http.StatusForbidden, "You are missing the role "+s.cfg.AccessRole+".")
		return
	}
	u, err := s.st.GetUser(r.Context(), se.Sub)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if u.Disabled() {
		apiError(w, http.StatusForbidden, "Your access is blocked. Please contact an administrator.")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 80 {
		apiError(w, http.StatusBadRequest, "Please enter a name with 1–80 characters.")
		return
	}
	valid := false
	for _, d := range s.cfg.KeyDayOptions() {
		valid = valid || d == in.Days
	}
	if !valid {
		apiError(w, http.StatusBadRequest, "Invalid lifetime.")
		return
	}
	var exp *time.Time
	if in.Days > 0 {
		t := time.Now().Add(time.Duration(in.Days) * 24 * time.Hour)
		exp = &t
	}
	plain, hash, display := keys.New()
	id := keys.ID()
	err = s.st.CreateKey(r.Context(), store.NewKey{ID: id, UserSub: se.Sub, Name: name, Prefix: display, Hash: hash, CreatedBy: se.Email, ExpiresAt: exp},
		s.cfg.MaxKeysPerUser)
	if errors.Is(err, store.ErrTooManyKeys) {
		apiError(w, http.StatusConflict, fmt.Sprintf("You already have %d active keys. Please revoke or delete one first.", s.cfg.MaxKeysPerUser))
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.audit(r.Context(), se.Email, "Key created", se.Email, id, fmt.Sprintf("%s (%s, %s)", name, display, daysLabel(in.Days)))
	s.log.Info("key created", "user", se.Email, "key", id)
	k, err := s.st.GetKey(r.Context(), id)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"key": toKeyJSON(k, time.Now()), "secret": plain})
}

// ---------- Revoke and delete (own keys or, as admin, all) ----------

func (s *Server) apiRevoke(admin bool) apiHandler {
	return func(w http.ResponseWriter, r *http.Request, se *store.Session) {
		k, ok := s.loadKey(w, r, se, admin)
		if !ok {
			return
		}
		owner := se.Sub
		if admin {
			owner = ""
		}
		if err := s.st.RevokeKey(r.Context(), k.ID, owner, se.Email); errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusConflict, "The key is already revoked.")
			return
		} else if err != nil {
			s.internalError(w, r, err)
			return
		}
		action := "Key revoked"
		if k.UserSub != se.Sub {
			action = "Key revoked (admin)"
		}
		s.audit(r.Context(), se.Email, action, k.UserEmail, k.ID, k.Name+" ("+k.Prefix+")")
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) apiDelete(admin bool) apiHandler {
	return func(w http.ResponseWriter, r *http.Request, se *store.Session) {
		k, ok := s.loadKey(w, r, se, admin)
		if !ok {
			return
		}
		owner := se.Sub
		if admin {
			owner = ""
		}
		if err := s.st.DeleteKey(r.Context(), k.ID, owner); errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusNotFound, "Key not found.")
			return
		} else if err != nil {
			s.internalError(w, r, err)
			return
		}
		action := "Key deleted"
		if k.UserSub != se.Sub {
			action = "Key deleted (admin)"
		}
		s.audit(r.Context(), se.Email, action, k.UserEmail, k.ID, fmt.Sprintf("%s (%s, was %s)", k.Name, k.Prefix, k.Status(time.Now())))
		s.log.Info("key deleted", "by", se.Email, "owner", k.UserEmail, "key", k.ID)
		w.WriteHeader(http.StatusNoContent)
	}
}

// loadKey loads the key from the path. Without admin rights only own keys.
func (s *Server) loadKey(w http.ResponseWriter, r *http.Request, se *store.Session, admin bool) (*store.Key, bool) {
	k, err := s.st.GetKey(r.Context(), r.PathValue("id"))
	if err == nil && !admin && k.UserSub != se.Sub {
		err = store.ErrNotFound
	}
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusNotFound, "Key not found.")
		return nil, false
	}
	if err != nil {
		s.internalError(w, r, err)
		return nil, false
	}
	return k, true
}

// ---------- Admin ----------

func (s *Server) apiAdminKeys(w http.ResponseWriter, r *http.Request, se *store.Session) {
	q := r.URL.Query()
	list, err := s.st.ListKeys(r.Context(), store.KeyFilter{Query: q.Get("q"), IncludeClosed: q.Get("all") == "1", Limit: 1000})
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toKeysJSON(list))
}

func (s *Server) apiAdminUsers(w http.ResponseWriter, r *http.Request, se *store.Session) {
	users, err := s.st.ListUsers(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	out := make([]userJSON, 0, len(users))
	for _, u := range users {
		out = append(out, toUserJSON(u))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiAudit(w http.ResponseWriter, r *http.Request, se *store.Session) {
	entries, err := s.st.ListAudit(r.Context(), 500)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	type entry struct {
		At         time.Time `json:"at"`
		Actor      string    `json:"actor"`
		Action     string    `json:"action"`
		TargetUser string    `json:"targetUser"`
		KeyID      string    `json:"keyId"`
		Detail     string    `json:"detail"`
	}
	out := make([]entry, 0, len(entries))
	for _, e := range entries {
		out = append(out, entry{e.At, e.Actor, e.Action, e.TargetUser, e.KeyID, e.Detail})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiAdminUser(action string) apiHandler {
	return func(w http.ResponseWriter, r *http.Request, se *store.Session) {
		var in struct {
			Reason string `json:"reason"`
		}
		if r.ContentLength != 0 && !readJSON(w, r, &in) {
			return
		}
		u, err := s.st.GetUser(r.Context(), r.PathValue("sub"))
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusNotFound, "User not found.")
			return
		}
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		result := map[string]any{}
		switch action {
		case "disable":
			if u.Sub == se.Sub {
				apiError(w, http.StatusBadRequest, "You cannot block yourself.")
				return
			}
			reason := strings.TrimSpace(in.Reason)
			if utf8.RuneCountInString(reason) > 200 {
				reason = string([]rune(reason)[:200])
			}
			err = s.st.SetUserDisabled(r.Context(), u.Sub, true, se.Email, reason)
			s.audit(r.Context(), se.Email, "User blocked", u.Email, "", reason)
		case "enable":
			err = s.st.SetUserDisabled(r.Context(), u.Sub, false, "", "")
			s.audit(r.Context(), se.Email, "User unblocked", u.Email, "", "")
		case "revoke-all":
			var n int64
			n, err = s.st.RevokeAllKeys(r.Context(), u.Sub, se.Email)
			result["revoked"] = n
			s.audit(r.Context(), se.Email, "All keys revoked", u.Email, "", fmt.Sprintf("%d keys", n))
		}
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

// ---------- Helpers ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// readJSON requires application/json (so foreign sites cannot submit simple
// forms) and at most 16 KiB.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		apiError(w, http.StatusUnsupportedMediaType, "JSON expected.")
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(v); err != nil {
		apiError(w, http.StatusBadRequest, "Invalid request.")
		return false
	}
	return true
}

func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("internal error", "path", r.URL.Path, "err", err)
	apiError(w, http.StatusInternalServerError, "Internal error. Please try again later.")
}

func daysLabel(d int) string {
	if d == 0 {
		return "no expiry"
	}
	return fmt.Sprintf("%d days", d)
}

// audit writes to the audit log. A failure does not undo the change (which
// already happened), but is logged as an error so it gets noticed.
func (s *Server) audit(ctx context.Context, actor, action, targetUser, keyID, detail string) {
	if err := s.st.Audit(ctx, actor, action, targetUser, keyID, detail); err != nil {
		s.log.Error("could not write audit entry", "err", err, "actor", actor, "action", action, "user", targetUser, "key", keyID, "detail", detail)
	}
}
