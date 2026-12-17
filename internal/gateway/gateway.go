// Package gateway prüft API-Schlüssel und leitet Anfragen mit der Identität
// des Schlüsselbesitzers an die Wingman-Plattform weiter.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Martj89/wingman-api-gateway/internal/keys"
	"github.com/Martj89/wingman-api-gateway/internal/store"
)

// Authenticator prüft einen Schlüssel-Hash (implementiert von store.Store).
type Authenticator interface {
	Authenticate(ctx context.Context, hash []byte) (*store.KeyOwner, error)
	TouchKey(ctx context.Context, id string, at time.Time) error
}

type Gateway struct {
	auth  Authenticator
	proxy *httputil.ReverseProxy
	log   *slog.Logger
	now   func() time.Time

	mu      sync.Mutex
	touched map[string]time.Time
}

// touchEvery begrenzt, wie oft "zuletzt benutzt" in die Datenbank geschrieben wird.
const touchEvery = time.Minute

// touchedPrune: ab so vielen gemerkten Schlüsseln werden veraltete Einträge entfernt.
const touchedPrune = 256

func New(upstream *url.URL, upstreamToken string, auth Authenticator, log *slog.Logger) *Gateway {
	g := &Gateway{auth: auth, log: log, now: time.Now, touched: map[string]time.Time{}}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host
			stripIdentity(pr.Out.Header)
			owner, ok := pr.In.Context().Value(ownerKey{}).(*store.KeyOwner)
			if !ok || owner == nil || owner.Email == "" {
				// Darf nicht vorkommen (ServeHTTP setzt den Besitzer). Falls doch:
				// nie ohne Identität weiterleiten, die Plattform erlaubt sonst
				// anonymen Zugriff. Ungültiges Ziel -> ErrorHandler -> 502.
				log.Error("Anfrage ohne Schlüsselbesitzer, nicht weitergeleitet", "path", pr.In.URL.Path)
				pr.Out.URL.Scheme, pr.Out.URL.Host = "invalid", "invalid"
				return
			}
			pr.Out.Header.Set("X-Forwarded-User", owner.Email)
			pr.Out.Header.Set("X-Forwarded-Email", owner.Email)
			if upstreamToken != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+upstreamToken)
			}
		},
		FlushInterval: -1, // Streaming (SSE) sofort durchreichen
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			log.Warn("Plattform nicht erreichbar", "path", r.URL.Path, "err", err)
			writeError(w, http.StatusBadGateway, "upstream_error", "Die Wingman-Plattform ist gerade nicht erreichbar.")
		},
	}
	return g
}

type ownerKey struct{}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := g.now()
	plain := bearer(r)
	if plain == "" {
		writeError(w, http.StatusUnauthorized, "missing_api_key", "API-Schlüssel fehlt (Authorization: Bearer wmk_…).")
		return
	}
	if !keys.LooksValid(plain) {
		writeError(w, http.StatusUnauthorized, "invalid_api_key", "API-Schlüssel ungültig.")
		return
	}
	owner, err := g.auth.Authenticate(r.Context(), keys.Hash(plain))
	if err != nil {
		code, msg := "invalid_api_key", "API-Schlüssel ungültig."
		switch {
		case errors.Is(err, store.ErrKeyExpired):
			code, msg = "expired_api_key", "API-Schlüssel abgelaufen."
		case errors.Is(err, store.ErrKeyRevoked):
			code, msg = "revoked_api_key", "API-Schlüssel widerrufen."
		case errors.Is(err, store.ErrUserBlocked):
			code, msg = "user_blocked", "Benutzer gesperrt."
		case !errors.Is(err, store.ErrKeyInvalid):
			g.log.Error("Schlüsselprüfung fehlgeschlagen", "err", err)
			writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "Schlüsselprüfung gerade nicht möglich.")
			return
		}
		g.log.Info("Schlüssel abgelehnt", "reason", code, "prefix", keys.Display(plain), "path", r.URL.Path)
		writeError(w, http.StatusUnauthorized, code, msg)
		return
	}
	g.touch(owner.KeyID)

	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	g.proxy.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), ownerKey{}, owner)))
	g.log.Info("api", "method", r.Method, "path", r.URL.Path, "status", sw.status,
		"user", owner.Email, "key", owner.KeyID, "ms", g.now().Sub(start).Milliseconds())
}

func (g *Gateway) touch(id string) {
	now := g.now()
	g.mu.Lock()
	last, ok := g.touched[id]
	if ok && now.Sub(last) < touchEvery {
		g.mu.Unlock()
		return
	}
	g.touched[id] = now
	if len(g.touched) > touchedPrune {
		for k, t := range g.touched {
			if now.Sub(t) >= touchEvery {
				delete(g.touched, k)
			}
		}
	}
	g.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := g.auth.TouchKey(ctx, id, now); err != nil {
			g.log.Warn("letzte Nutzung nicht gespeichert", "key", id, "err", err)
		}
	}()
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	// Manche Clients (z. B. Anthropic-kompatible) schicken x-api-key.
	return strings.TrimSpace(r.Header.Get("X-Api-Key"))
}

// stripIdentity entfernt alles, womit ein Client eine Identität vortäuschen könnte.
func stripIdentity(h http.Header) {
	for name := range h {
		n := strings.ToLower(name)
		if strings.HasPrefix(n, "x-forwarded-") || strings.HasPrefix(n, "x-auth-request-") ||
			strings.HasPrefix(n, "x-remote-") || strings.HasPrefix(n, "x-user") ||
			n == "authorization" || n == "proxy-authorization" || n == "x-api-key" ||
			n == "cookie" || n == "forwarded" || n == "x-real-ip" {
			h.Del(name)
		}
	}
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="wingman"`)
	}
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{"message": msg, "type": "invalid_request_error", "code": code},
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
