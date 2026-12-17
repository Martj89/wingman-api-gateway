// Package web stellt die Oberfläche bereit: eigene Schlüssel verwalten und,
// für Admins, alle Schlüssel und Benutzer.
package web

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/Martj89/wingman-api-gateway/internal/config"
	"github.com/Martj89/wingman-api-gateway/internal/keys"
	"github.com/Martj89/wingman-api-gateway/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

type Server struct {
	cfg *config.Config
	st  *store.Store
	log *slog.Logger
	loc *time.Location

	mu         sync.Mutex
	provider   *oidc.Provider
	endSession string

	pages map[string]*template.Template
}

func New(cfg *config.Config, st *store.Store, log *slog.Logger) (*Server, error) {
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		loc = time.UTC
	}
	s := &Server{cfg: cfg, st: st, log: log, loc: loc, pages: map[string]*template.Template{}}
	funcs := template.FuncMap{
		"date": func(t *time.Time) string {
			if t == nil {
				return "–"
			}
			return t.In(s.loc).Format("02.01.2006 15:04")
		},
		"day": func(t *time.Time) string {
			if t == nil {
				return "unbegrenzt"
			}
			return t.In(s.loc).Format("02.01.2006")
		},
		"ptr":    func(t time.Time) *time.Time { return &t },
		"status": func(k *store.Key) string { return k.Status(time.Now()) },
		"days": func(d int) string {
			switch d {
			case 0:
				return "unbegrenzt"
			case 1:
				return "1 Tag"
			default:
				return fmt.Sprintf("%d Tage", d)
			}
		},
	}
	for _, page := range []string{"keys", "admin", "audit", "error"} {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/"+page+".html")
		if err != nil {
			return nil, fmt.Errorf("Vorlage %s: %w", page, err)
		}
		s.pages[page] = t
	}
	return s, nil
}

func (s *Server) Register(mux *http.ServeMux) {
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("GET /callback", s.handleCallback)
	mux.HandleFunc("POST /logout", s.requireSession(false, s.handleLogout))

	mux.HandleFunc("GET /{$}", s.requireSession(false, s.handleKeys))
	mux.HandleFunc("POST /keys", s.requireSession(false, s.handleCreateKey))
	mux.HandleFunc("POST /keys/{id}/revoke", s.requireSession(false, s.handleRevokeOwn))
	mux.HandleFunc("POST /keys/{id}/delete", s.requireSession(false, s.handleDelete(false)))

	mux.HandleFunc("GET /admin", s.requireSession(true, s.handleAdmin))
	mux.HandleFunc("GET /admin/audit", s.requireSession(true, s.handleAudit))
	mux.HandleFunc("POST /admin/keys/{id}/revoke", s.requireSession(true, s.handleAdminRevoke))
	mux.HandleFunc("POST /admin/keys/{id}/delete", s.requireSession(true, s.handleDelete(true)))
	mux.HandleFunc("POST /admin/users/{sub}/disable", s.requireSession(true, s.handleAdminUser("disable")))
	mux.HandleFunc("POST /admin/users/{sub}/enable", s.requireSession(true, s.handleAdminUser("enable")))
	mux.HandleFunc("POST /admin/users/{sub}/revoke-all", s.requireSession(true, s.handleAdminUser("revoke-all")))
}

// ---------- eigene Schlüssel ----------

type flash struct {
	Kind    string `json:"k"` // "key", "ok", "err"
	Message string `json:"m"`
	Key     string `json:"key,omitempty"`
}

func (s *Server) handleKeys(w http.ResponseWriter, r *http.Request, se *store.Session) {
	list, err := s.st.ListKeys(r.Context(), store.KeyFilter{UserSub: se.Sub, IncludeClosed: true, Limit: 100})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	user, err := s.st.GetUser(r.Context(), se.Sub)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, se, "keys", map[string]any{
		"Keys":        list,
		"User":        user,
		"DayOptions":  s.cfg.KeyDayOptions(),
		"DefaultDays": s.cfg.DefaultKeyDays,
		"MaxKeys":     s.cfg.MaxKeysPerUser,
		"APIBase":     s.cfg.PublicURL.String() + "/v1",
	})
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request, se *store.Session) {
	if !se.CanUse {
		s.back(w, r, "/", flash{Kind: "err", Message: "Dir fehlt die Rolle " + s.cfg.AccessRole + "."})
		return
	}
	if u, err := s.st.GetUser(r.Context(), se.Sub); err != nil || u.Disabled() {
		s.back(w, r, "/", flash{Kind: "err", Message: "Dein Zugang ist gesperrt. Bitte wende dich an einen Administrator."})
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" || utf8.RuneCountInString(name) > 80 {
		s.back(w, r, "/", flash{Kind: "err", Message: "Bitte einen Namen mit 1–80 Zeichen angeben (z. B. „opencode Laptop“)."})
		return
	}
	daysOK := false
	days, err := strconv.Atoi(r.PostFormValue("days"))
	for _, d := range s.cfg.KeyDayOptions() {
		daysOK = daysOK || (err == nil && d == days)
	}
	if !daysOK {
		s.back(w, r, "/", flash{Kind: "err", Message: "Ungültige Laufzeit."})
		return
	}
	var exp *time.Time
	if days > 0 {
		t := time.Now().Add(time.Duration(days) * 24 * time.Hour)
		exp = &t
	}
	plain, hash, display := keys.New()
	id := keys.ID()
	err = s.st.CreateKey(r.Context(), store.NewKey{ID: id, UserSub: se.Sub, Name: name, Prefix: display, Hash: hash, CreatedBy: se.Email, ExpiresAt: exp},
		s.cfg.MaxKeysPerUser)
	if errors.Is(err, store.ErrTooManyKeys) {
		s.back(w, r, "/", flash{Kind: "err", Message: fmt.Sprintf("Du hast bereits %d aktive Schlüssel. Bitte widerrufe zuerst einen.", s.cfg.MaxKeysPerUser)})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.st.Audit(r.Context(), se.Email, "Schlüssel erstellt", se.Email, id, fmt.Sprintf("%s (%s, %s)", name, display, daysLabel(days)))
	s.log.Info("Schlüssel erstellt", "user", se.Email, "key", id)
	s.back(w, r, "/", flash{Kind: "key", Message: "Schlüssel „" + name + "“ erstellt.", Key: plain})
}

func (s *Server) handleRevokeOwn(w http.ResponseWriter, r *http.Request, se *store.Session) {
	id := r.PathValue("id")
	if err := s.st.RevokeKey(r.Context(), id, se.Sub, se.Email); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.back(w, r, "/", flash{Kind: "err", Message: "Schlüssel nicht gefunden oder schon widerrufen."})
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.st.Audit(r.Context(), se.Email, "Schlüssel widerrufen", se.Email, id, "")
	s.back(w, r, "/", flash{Kind: "ok", Message: "Schlüssel widerrufen."})
}

// ---------- Admin ----------

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request, se *store.Session) {
	q := r.URL.Query()
	all := q.Get("all") == "1"
	list, err := s.st.ListKeys(r.Context(), store.KeyFilter{Query: q.Get("q"), IncludeClosed: all, Limit: 500})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	users, err := s.st.ListUsers(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, se, "admin", map[string]any{"Keys": list, "Users": users, "Query": q.Get("q"), "All": all})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, se *store.Session) {
	entries, err := s.st.ListAudit(r.Context(), 300)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, se, "audit", map[string]any{"Entries": entries})
}

// adminReturn liefert die Verwaltungsseite mit dem aktuellen Filter zurück.
func adminReturn(r *http.Request) string {
	if q := r.PostFormValue("return"); strings.HasPrefix(q, "/admin?") && !strings.ContainsAny(q, "\r\n\\") {
		return q
	}
	return "/admin"
}

func (s *Server) handleAdminRevoke(w http.ResponseWriter, r *http.Request, se *store.Session) {
	id := r.PathValue("id")
	k, err := s.st.GetKey(r.Context(), id)
	if err == nil {
		err = s.st.RevokeKey(r.Context(), id, "", se.Email)
	}
	if errors.Is(err, store.ErrNotFound) {
		s.back(w, r, adminReturn(r), flash{Kind: "err", Message: "Schlüssel nicht gefunden oder schon widerrufen."})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.st.Audit(r.Context(), se.Email, "Schlüssel widerrufen (Admin)", k.UserEmail, id, k.Name+" ("+k.Prefix+")")
	s.back(w, r, adminReturn(r), flash{Kind: "ok", Message: "Schlüssel „" + k.Name + "“ von " + k.UserEmail + " widerrufen."})
}

// handleDelete löscht einen Schlüssel endgültig: eigene, oder als Admin beliebige.
func (s *Server) handleDelete(admin bool) pageHandler {
	return func(w http.ResponseWriter, r *http.Request, se *store.Session) {
		back, owner := "/", se.Sub
		if admin {
			back, owner = adminReturn(r), ""
		}
		id := r.PathValue("id")
		k, err := s.st.GetKey(r.Context(), id)
		if err == nil && owner != "" && k.UserSub != owner {
			err = store.ErrNotFound
		}
		if err == nil {
			err = s.st.DeleteKey(r.Context(), id, owner)
		}
		if errors.Is(err, store.ErrNotFound) {
			s.back(w, r, back, flash{Kind: "err", Message: "Schlüssel nicht gefunden."})
			return
		}
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		action := "Schlüssel gelöscht"
		if admin && k.UserSub != se.Sub {
			action = "Schlüssel gelöscht (Admin)"
		}
		s.st.Audit(r.Context(), se.Email, action, k.UserEmail, id, fmt.Sprintf("%s (%s, war %s)", k.Name, k.Prefix, k.Status(time.Now())))
		s.log.Info("Schlüssel gelöscht", "by", se.Email, "owner", k.UserEmail, "key", id)
		s.back(w, r, back, flash{Kind: "ok", Message: "Schlüssel „" + k.Name + "“ gelöscht."})
	}
}

func (s *Server) handleAdminUser(action string) pageHandler {
	return func(w http.ResponseWriter, r *http.Request, se *store.Session) {
		u, err := s.st.GetUser(r.Context(), r.PathValue("sub"))
		if errors.Is(err, store.ErrNotFound) {
			s.back(w, r, "/admin", flash{Kind: "err", Message: "Benutzer nicht gefunden."})
			return
		}
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		var msg string
		if action == "disable" && u.Sub == se.Sub {
			s.back(w, r, "/admin", flash{Kind: "err", Message: "Du kannst dich nicht selbst sperren."})
			return
		}
		switch action {
		case "disable":
			reason := strings.TrimSpace(r.PostFormValue("reason"))
			if utf8.RuneCountInString(reason) > 200 {
				reason = string([]rune(reason)[:200])
			}
			err = s.st.SetUserDisabled(r.Context(), u.Sub, true, se.Email, reason)
			msg = u.Email + " gesperrt. Seine Schlüssel funktionieren nicht mehr."
			s.st.Audit(r.Context(), se.Email, "Benutzer gesperrt", u.Email, "", reason)
		case "enable":
			err = s.st.SetUserDisabled(r.Context(), u.Sub, false, "", "")
			msg = u.Email + " entsperrt."
			s.st.Audit(r.Context(), se.Email, "Benutzer entsperrt", u.Email, "", "")
		case "revoke-all":
			var n int64
			n, err = s.st.RevokeAllKeys(r.Context(), u.Sub, se.Email)
			msg = fmt.Sprintf("%d Schlüssel von %s widerrufen.", n, u.Email)
			s.st.Audit(r.Context(), se.Email, "Alle Schlüssel widerrufen", u.Email, "", fmt.Sprintf("%d Schlüssel", n))
		}
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.back(w, r, "/admin", flash{Kind: "ok", Message: msg})
	}
}

// ---------- Darstellung ----------

func (s *Server) back(w http.ResponseWriter, r *http.Request, to string, f flash) {
	if _, h, err := s.session(r); err == nil {
		b, _ := json.Marshal(f)
		if err := s.st.SetFlash(r.Context(), h, string(b)); err != nil {
			s.log.Warn("Hinweis nicht gespeichert", "err", err)
		}
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, se *store.Session, page string, data map[string]any) {
	s.renderStatus(w, r, se, page, data, http.StatusOK)
}

func (s *Server) renderStatus(w http.ResponseWriter, r *http.Request, se *store.Session, page string, data map[string]any, status int) {
	if data == nil {
		data = map[string]any{}
	}
	data["Session"] = se
	data["Page"] = page
	data["AccessRole"] = s.cfg.AccessRole
	data["AdminRole"] = s.cfg.AdminRole
	if se != nil {
		if _, h, err := s.session(r); err == nil {
			if raw, err := s.st.TakeFlash(r.Context(), h); err == nil && raw != "" {
				var f flash
				if json.Unmarshal([]byte(raw), &f) == nil {
					data["Flash"] = f
				}
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := s.pages[page].Execute(w, data); err != nil {
		s.log.Error("Seite nicht darstellbar", "page", page, "err", err)
	}
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.renderStatus(w, r, nil, "error", map[string]any{"Message": msg, "Status": status}, status)
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("interner Fehler", "path", r.URL.Path, "err", err)
	s.renderError(w, r, http.StatusInternalServerError, "Interner Fehler. Bitte später erneut versuchen.")
}

func daysLabel(d int) string {
	if d == 0 {
		return "unbegrenzt"
	}
	return fmt.Sprintf("%d Tage", d)
}

// SecurityHeaders setzt strenge Browser-Sicherheitsheader für die Oberfläche.
// formOrigin ist die Keycloak-Adresse, zu der das Abmelde-Formular weiterleitet.
func SecurityHeaders(formOrigin string, next http.Handler) http.Handler {
	csp := "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self' " + formOrigin
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}
