// Package web stellt die Oberfläche (React-App aus dist/app) und ihre JSON-API
// bereit: eigene Schlüssel verwalten und, für Admins, alle Schlüssel und Benutzer.
package web

import (
	"embed"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/Martj89/wingman-api-gateway/internal/config"
	"github.com/Martj89/wingman-api-gateway/internal/store"
)

// dist/app wird beim Bau von Vite befüllt (siehe web/ und Dockerfile).
//
//go:embed all:dist
var distFS embed.FS

type Server struct {
	cfg *config.Config
	st  *store.Store
	log *slog.Logger
	ui  fs.FS

	mu         sync.Mutex
	provider   *oidc.Provider
	endSession string
}

func New(cfg *config.Config, st *store.Store, log *slog.Logger) (*Server, error) {
	ui, err := fs.Sub(distFS, "dist/app")
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, st: st, log: log, ui: ui}, nil
}

// WithUI ersetzt die eingebettete Oberfläche (für Tests).
func (s *Server) WithUI(ui fs.FS) *Server {
	s.ui = ui
	return s
}

func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("GET /callback", s.handleCallback)

	// Seiten der App: mit Sitzung, sonst Login. /fehler ist öffentlich.
	for _, p := range []string{"/{$}", "/verwaltung", "/protokoll"} {
		mux.HandleFunc("GET "+p, s.requirePage(s.serveIndex))
	}
	mux.HandleFunc("GET /fehler", s.serveIndex)
	mux.HandleFunc("GET /assets/", s.serveAsset)
	mux.HandleFunc("GET /favicon.svg", s.serveAsset)

	mux.HandleFunc("GET /api/me", s.api(false, s.apiMe))
	mux.HandleFunc("POST /api/logout", s.api(false, s.apiLogout))
	mux.HandleFunc("GET /api/keys", s.api(false, s.apiListOwn))
	mux.HandleFunc("POST /api/keys", s.api(false, s.apiCreateKey))
	mux.HandleFunc("POST /api/keys/{id}/revoke", s.api(false, s.apiRevoke(false)))
	mux.HandleFunc("DELETE /api/keys/{id}", s.api(false, s.apiDelete(false)))

	mux.HandleFunc("GET /api/admin/keys", s.api(true, s.apiAdminKeys))
	mux.HandleFunc("POST /api/admin/keys/{id}/revoke", s.api(true, s.apiRevoke(true)))
	mux.HandleFunc("DELETE /api/admin/keys/{id}", s.api(true, s.apiDelete(true)))
	mux.HandleFunc("GET /api/admin/users", s.api(true, s.apiAdminUsers))
	mux.HandleFunc("POST /api/admin/users/{sub}/disable", s.api(true, s.apiAdminUser("disable")))
	mux.HandleFunc("POST /api/admin/users/{sub}/enable", s.api(true, s.apiAdminUser("enable")))
	mux.HandleFunc("POST /api/admin/users/{sub}/revoke-all", s.api(true, s.apiAdminUser("revoke-all")))
	mux.HandleFunc("GET /api/admin/audit", s.api(true, s.apiAudit))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		apiError(w, http.StatusNotFound, "Unbekannter Endpunkt.")
	})
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	b, err := fs.ReadFile(s.ui, "index.html")
	if err != nil {
		http.Error(w, "Die Oberfläche ist nicht gebaut (web/: npm run build).", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

// serveAsset liefert gebaute Dateien. Dateien unter /assets/ tragen einen
// Inhalts-Hash im Namen und dürfen lange zwischengespeichert werden.
func (s *Server) serveAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeFileFS(w, r, s.ui, name)
}

// SecurityHeaders setzt strenge Browser-Sicherheitsheader für die Oberfläche.
// Skripte nur von hier; Inline-Styles sind erlaubt, weil Headless UI und
// sonner Positionen per style-Attribut setzen.
func SecurityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; " +
		"frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		// Über HTTP ignorieren Browser den Header, deshalb darf er immer gesetzt werden.
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}
