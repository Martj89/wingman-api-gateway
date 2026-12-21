package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Martj89/wingman-api-gateway/internal/keys"
	"github.com/Martj89/wingman-api-gateway/internal/store"
)

const (
	sessionCookieName = "wag_session"
	loginCookieName   = "wag_login"
	csrfHeader        = "X-CSRF-Token"
)

// cookieName adds the __Host- prefix over HTTPS: the browser then only accepts
// the cookie if it is Secure, has Path=/ and no Domain, so a sibling subdomain
// cannot plant or overwrite it. Plain HTTP (local development) keeps the name.
func (s *Server) cookieName(base string) string {
	if s.cfg.SecureCookies() {
		return "__Host-" + base
	}
	return base
}

// oidcClient loads the OIDC configuration (discovery) on first use, so the
// gateway also starts while the provider is unreachable.
func (s *Server) oidcClient(ctx context.Context) (*oidc.Provider, *oauth2.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provider == nil {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		p, err := oidc.NewProvider(ctx, s.cfg.OIDCIssuer)
		if err != nil {
			return nil, nil, err
		}
		var meta struct {
			EndSession string `json:"end_session_endpoint"`
		}
		_ = p.Claims(&meta)
		s.provider, s.endSession = p, meta.EndSession
		switch s.cfg.OIDCLogoutURL {
		case "":
		case "off":
			s.endSession = ""
		default:
			s.endSession = s.cfg.OIDCLogoutURL
		}
	}
	oc := &oauth2.Config{
		ClientID:     s.cfg.OIDCClientID,
		ClientSecret: s.cfg.OIDCClientSecret,
		Endpoint:     s.provider.Endpoint(),
		RedirectURL:  s.cfg.PublicURL.String() + "/callback",
		Scopes:       s.cfg.OIDCScopes,
	}
	return s.provider, oc, nil
}

type loginState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"`
}

// loginFailed redirects to the UI's public error page. Only a code is passed;
// the UI picks the text, so nobody can inject arbitrary messages via a link.
func loginFailed(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/error?reason="+url.QueryEscape(code), http.StatusFound)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	_, oc, err := s.oidcClient(r.Context())
	if err != nil {
		s.log.Error("OIDC provider unreachable", "err", err)
		loginFailed(w, r, "provider")
		return
	}
	ls := loginState{State: keys.Token(), Nonce: keys.Token(), Verifier: oauth2.GenerateVerifier(), Expires: time.Now().Add(10 * time.Minute).Unix()}
	s.setSigned(w, s.cookieName(loginCookieName), ls, 10*time.Minute)
	http.Redirect(w, r, oc.AuthCodeURL(ls.State, oidc.Nonce(ls.Nonce), oauth2.S256ChallengeOption(ls.Verifier)), http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	var ls loginState
	ok := s.getSigned(r, s.cookieName(loginCookieName), &ls)
	s.clearCookie(w, s.cookieName(loginCookieName))
	q := r.URL.Query()
	if q.Get("error") != "" {
		loginFailed(w, r, "cancelled")
		return
	}
	if !ok || ls.Expires < time.Now().Unix() || q.Get("state") == "" || !hmac.Equal([]byte(q.Get("state")), []byte(ls.State)) {
		loginFailed(w, r, "expired")
		return
	}
	p, oc, err := s.oidcClient(r.Context())
	if err != nil {
		loginFailed(w, r, "provider")
		return
	}
	tok, err := oc.Exchange(r.Context(), q.Get("code"), oauth2.VerifierOption(ls.Verifier))
	if err != nil {
		s.log.Warn("code exchange failed", "err", err)
		loginFailed(w, r, "failed")
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: s.cfg.OIDCClientID}).Verify(r.Context(), rawID)
	if err != nil || idt.Nonce != ls.Nonce {
		s.log.Warn("invalid ID token", "err", err)
		loginFailed(w, r, "failed")
		return
	}
	var idc map[string]any
	if err := idt.Claims(&idc); err != nil {
		loginFailed(w, r, "failed")
		return
	}
	sub := idt.Subject
	sources := []map[string]any{idc}
	// By default Keycloak puts realm roles only into the access token. It only
	// counts if it is a valid JWT from this provider for this client.
	if at, err := p.Verifier(&oidc.Config{SkipClientIDCheck: true}).Verify(r.Context(), tok.AccessToken); err == nil {
		var ac map[string]any
		if at.Claims(&ac) == nil && at.Subject == sub && audienceHas(ac, s.cfg.OIDCClientID) {
			sources = append(sources, ac)
		}
	}
	if s.cfg.OIDCUserinfo {
		ui, err := p.UserInfo(r.Context(), oauth2.StaticTokenSource(tok))
		var uc map[string]any
		if err != nil || ui.Subject != sub || ui.Claims(&uc) != nil {
			s.log.Warn("cannot read userinfo", "err", err)
			loginFailed(w, r, "failed")
			return
		}
		sources = append(sources, uc)
	}
	// first returns the first non-empty string claim (ID token, access token, userinfo).
	first := func(path string) string {
		for _, m := range sources {
			if v := claimString(m, path); v != "" {
				return v
			}
		}
		return ""
	}
	var roles []string
	for _, m := range sources {
		for _, path := range s.cfg.OIDCRolesClaims {
			roles = append(roles, claimStrings(m, path)...)
		}
	}

	email := strings.ToLower(first(s.cfg.OIDCEmailClaim))
	if email == "" || !strings.Contains(email, "@") {
		s.log.Info("login rejected: no email", "sub", sub, "claim", s.cfg.OIDCEmailClaim)
		loginFailed(w, r, "no_email")
		return
	}
	if s.cfg.OIDCRequireEmailVerified && !slices.ContainsFunc(sources, func(m map[string]any) bool { return claimTrue(m, "email_verified") }) {
		s.log.Info("login rejected: email not verified", "user", email)
		loginFailed(w, r, "email_unverified")
		return
	}
	name := first(s.cfg.OIDCNameClaim)
	if name == "" {
		name = first("preferred_username")
	}
	canUse := s.cfg.AccessRole == "*" || slices.Contains(roles, s.cfg.AccessRole)
	isAdmin := slices.Contains(roles, s.cfg.AdminRole)
	if !canUse && !isAdmin {
		s.log.Info("login rejected: no role", "user", email, "roles", len(roles))
		loginFailed(w, r, "no_role")
		return
	}
	if err := s.st.UpsertUser(r.Context(), sub, email, name); err != nil {
		s.log.Error("could not save user", "err", err)
		loginFailed(w, r, "failed")
		return
	}
	id := keys.Token()
	se := store.Session{Sub: sub, Email: email, Name: name, CanUse: canUse, IsAdmin: isAdmin, CSRF: keys.Token(), IDToken: rawID,
		ExpiresAt: time.Now().Add(s.cfg.SessionTTL)}
	if err := s.st.CreateSession(r.Context(), keys.Hash(id), se); err != nil {
		s.log.Error("could not save session", "err", err)
		loginFailed(w, r, "failed")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(sessionCookieName), Value: id, Path: "/", HttpOnly: true, Secure: s.cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode, Expires: se.ExpiresAt})
	s.log.Info("login", "user", email, "admin", isAdmin)
	http.Redirect(w, r, "/", http.StatusFound)
}

// apiLogout ends the session and returns the provider's logout URL.
func (s *Server) apiLogout(w http.ResponseWriter, r *http.Request, se *store.Session) {
	if c, err := r.Cookie(s.cookieName(sessionCookieName)); err == nil {
		s.st.DeleteSession(r.Context(), keys.Hash(c.Value))
	}
	s.clearCookie(w, s.cookieName(sessionCookieName))
	target := "/"
	if _, _, err := s.oidcClient(r.Context()); err == nil && s.endSession != "" {
		v := url.Values{"post_logout_redirect_uri": {s.cfg.PublicURL.String() + "/"}, "client_id": {s.cfg.OIDCClientID}}
		if se.IDToken != "" {
			v.Set("id_token_hint", se.IDToken)
		}
		target = s.endSession + "?" + v.Encode()
	}
	writeJSON(w, http.StatusOK, map[string]string{"redirect": target})
}

// session returns the request's session or ErrNotFound.
func (s *Server) session(r *http.Request) (*store.Session, error) {
	c, err := r.Cookie(s.cookieName(sessionCookieName))
	if err != nil || c.Value == "" {
		return nil, store.ErrNotFound
	}
	return s.st.GetSession(r.Context(), keys.Hash(c.Value))
}

type apiHandler func(w http.ResponseWriter, r *http.Request, se *store.Session)

// api protects an API endpoint: a session is required, changes need the CSRF
// header and a matching origin, admin endpoints need the admin role.
func (s *Server) api(admin bool, h apiHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		se, err := s.session(r)
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusUnauthorized, "Your session has expired. Please sign in again.")
			return
		}
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		if r.Method != http.MethodGet && !s.validWrite(r, se) {
			apiError(w, http.StatusForbidden, "Security check failed. Please reload the page.")
			return
		}
		if admin && !se.IsAdmin {
			apiError(w, http.StatusForbidden, "Administrators only ("+s.cfg.AdminRole+").")
			return
		}
		if admin {
			// The role is fixed at login; a block takes effect immediately.
			u, err := s.st.GetUser(r.Context(), se.Sub)
			if err != nil {
				s.internalError(w, r, err)
				return
			}
			if u.Disabled() {
				apiError(w, http.StatusForbidden, "Your access is blocked. Please contact an administrator.")
				return
			}
		}
		h(w, r, se)
	}
}

// requirePage serves the UI only with a session, otherwise it redirects to login.
func (s *Server) requirePage(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.session(r); err != nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		next(w, r)
	}
}

func (s *Server) validWrite(r *http.Request, se *store.Session) bool {
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || u.Scheme != s.cfg.PublicURL.Scheme || u.Host != s.cfg.PublicURL.Host {
			return false
		}
	}
	return hmac.Equal([]byte(r.Header.Get(csrfHeader)), []byte(se.CSRF))
}

// ---------- signed cookies ----------

func (s *Server) setSigned(w http.ResponseWriter, name string, v any, ttl time.Duration) {
	b, _ := json.Marshal(v)
	payload := base64.RawURLEncoding.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{Name: name, Value: payload + "." + s.sign(name, payload), Path: "/", HttpOnly: true,
		Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode, MaxAge: int(ttl.Seconds())})
}

func (s *Server) getSigned(r *http.Request, name string, v any) bool {
	c, err := r.Cookie(name)
	if err != nil {
		return false
	}
	payload, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(s.sign(name, payload))) {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	return err == nil && json.Unmarshal(b, v) == nil
}

func (s *Server) sign(name, payload string) string {
	m := hmac.New(sha256.New, s.cfg.SessionSecret)
	m.Write([]byte(name + "|" + payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Server) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", HttpOnly: true, Secure: s.cfg.SecureCookies(), MaxAge: -1})
}
