// Package gateway validates API keys and forwards requests to the Wingman
// platform with the identity of the key owner.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Martj89/wingman-api-gateway/internal/keys"
	"github.com/Martj89/wingman-api-gateway/internal/store"
)

// Authenticator checks a key hash (implemented by store.Store).
type Authenticator interface {
	Authenticate(ctx context.Context, hash []byte) (*store.KeyOwner, error)
	TouchKey(ctx context.Context, id string, at time.Time) error
}

type Gateway struct {
	auth  Authenticator
	proxy *httputil.ReverseProxy
	log   *slog.Logger
	now   func() time.Time

	limits *limiter

	mu      sync.Mutex
	touched map[string]time.Time
}

// touchEvery limits how often "last used" is written to the database.
const touchEvery = time.Minute

// touchedPrune: above this many remembered keys, entries older than touchEvery
// are removed. It is a pruning threshold, not a cap: the map holds at most the
// keys used within the last touchEvery. Evicting fresh entries would only cause
// extra database writes.
const touchedPrune = 256

func New(upstream *url.URL, upstreamToken string, auth Authenticator, log *slog.Logger) *Gateway {
	g := &Gateway{auth: auth, log: log, now: time.Now, touched: map[string]time.Time{}, limits: newLimiter(Limits{})}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host
			stripIdentity(pr.Out.Header)
			owner, ok := pr.In.Context().Value(ownerKey{}).(*store.KeyOwner)
			if !ok || owner == nil || owner.Email == "" {
				// Must not happen (ServeHTTP sets the owner). If it does, never
				// forward without an identity, since the platform would otherwise
				// allow anonymous access. Invalid target -> ErrorHandler -> 502.
				log.Error("request without key owner, not forwarded", "path", pr.In.URL.Path)
				pr.Out.URL.Scheme, pr.Out.URL.Host = "invalid", "invalid"
				return
			}
			pr.Out.Header.Set("X-Forwarded-User", owner.Email)
			pr.Out.Header.Set("X-Forwarded-Email", owner.Email)
			if upstreamToken != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+upstreamToken)
			}
		},
		FlushInterval: -1, // pass streaming (SSE) through immediately
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body too large.")
				return
			}
			log.Warn("platform unreachable", "path", r.URL.Path, "err", err)
			writeError(w, http.StatusBadGateway, "upstream_error", "The Wingman platform is currently unreachable.")
		},
	}
	return g
}

// Limit sets the per-user limits. Call it before the gateway serves requests.
func (g *Gateway) Limit(l Limits) { g.limits = newLimiter(l) }

type ownerKey struct{}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := g.now()
	plain := bearer(r)
	if plain == "" {
		writeError(w, http.StatusUnauthorized, "missing_api_key", "Missing API key (Authorization: Bearer wmk_…).")
		return
	}
	if !keys.LooksValid(plain) {
		writeError(w, http.StatusUnauthorized, "invalid_api_key", "Invalid API key.")
		return
	}
	owner, err := g.auth.Authenticate(r.Context(), keys.Hash(plain))
	if err != nil {
		code, msg := "invalid_api_key", "Invalid API key."
		switch {
		case errors.Is(err, store.ErrKeyExpired):
			code, msg = "expired_api_key", "API key expired."
		case errors.Is(err, store.ErrKeyRevoked):
			code, msg = "revoked_api_key", "API key revoked."
		case errors.Is(err, store.ErrUserBlocked):
			code, msg = "user_blocked", "User is blocked."
		case !errors.Is(err, store.ErrKeyInvalid):
			g.log.Error("key check failed", "err", err)
			writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "Key check currently unavailable.")
			return
		}
		g.log.Info("key rejected", "reason", code, "prefix", keys.Display(plain), "path", r.URL.Path)
		writeError(w, http.StatusUnauthorized, code, msg)
		return
	}
	g.touch(owner.KeyID)

	release, retry, reason := g.limits.acquire(owner.Sub, g.now())
	if release == nil {
		g.log.Info("request limited", "reason", reason, "user", owner.Email, "key", owner.KeyID, "path", r.URL.Path)
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
		writeError(w, http.StatusTooManyRequests, reason, "Too many requests, please retry later.")
		return
	}
	defer release()
	if max := g.limits.limits.MaxBodyBytes; max > 0 {
		if r.ContentLength > max {
			writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body too large.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, max)
	}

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
			g.log.Warn("could not record last use", "key", id, "err", err)
		}
	}()
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	// Some clients (e.g. Anthropic-compatible ones) send x-api-key.
	return strings.TrimSpace(r.Header.Get("X-Api-Key"))
}

// stripIdentity removes everything a client could use to spoof an identity.
func stripIdentity(h http.Header) {
	for name := range h {
		n := strings.ToLower(name)
		if strings.HasPrefix(n, "x-forwarded-") || strings.HasPrefix(n, "x-auth-") || strings.HasPrefix(n, "x-authenticated-") ||
			strings.HasPrefix(n, "x-remote-") || strings.HasPrefix(n, "remote-") || strings.HasPrefix(n, "x-user") ||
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
	kind := "invalid_request_error"
	if status == http.StatusTooManyRequests {
		kind = "rate_limit_error"
	}
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{"message": msg, "type": kind, "code": code},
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
