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
	sessionCookie = "wag_session"
	loginCookie   = "wag_login"
)

// oidcClient lädt die Keycloak-Konfiguration beim ersten Bedarf, damit das
// Gateway auch startet, wenn Keycloak gerade nicht erreichbar ist.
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
	}
	oc := &oauth2.Config{
		ClientID:     s.cfg.OIDCClientID,
		ClientSecret: s.cfg.OIDCClientSecret,
		Endpoint:     s.provider.Endpoint(),
		RedirectURL:  s.cfg.PublicURL.String() + "/callback",
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}
	return s.provider, oc, nil
}

type loginState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	_, oc, err := s.oidcClient(r.Context())
	if err != nil {
		s.log.Error("Keycloak nicht erreichbar", "err", err)
		s.renderError(w, r, http.StatusServiceUnavailable, "Die Anmeldung (Keycloak) ist gerade nicht erreichbar. Bitte später erneut versuchen.")
		return
	}
	ls := loginState{State: keys.Token(), Nonce: keys.Token(), Verifier: oauth2.GenerateVerifier(), Expires: time.Now().Add(10 * time.Minute).Unix()}
	s.setSigned(w, loginCookie, ls, 10*time.Minute)
	http.Redirect(w, r, oc.AuthCodeURL(ls.State, oidc.Nonce(ls.Nonce), oauth2.S256ChallengeOption(ls.Verifier)), http.StatusFound)
}

type claims struct {
	Sub               string `json:"sub"`
	Email             string `json:"email"`
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
	Azp               string `json:"azp"`
	RealmAccess       struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	var ls loginState
	ok := s.getSigned(r, loginCookie, &ls)
	s.clearCookie(w, loginCookie)
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		s.renderError(w, r, http.StatusForbidden, "Anmeldung abgebrochen: "+e)
		return
	}
	if !ok || ls.Expires < time.Now().Unix() || q.Get("state") == "" || !hmac.Equal([]byte(q.Get("state")), []byte(ls.State)) {
		s.renderError(w, r, http.StatusBadRequest, "Die Anmeldung ist abgelaufen oder ungültig. Bitte erneut anmelden.")
		return
	}
	p, oc, err := s.oidcClient(r.Context())
	if err != nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Keycloak ist gerade nicht erreichbar.")
		return
	}
	tok, err := oc.Exchange(r.Context(), q.Get("code"), oauth2.VerifierOption(ls.Verifier))
	if err != nil {
		s.log.Warn("Code-Austausch fehlgeschlagen", "err", err)
		s.renderError(w, r, http.StatusBadGateway, "Die Anmeldung konnte nicht abgeschlossen werden.")
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: s.cfg.OIDCClientID}).Verify(r.Context(), rawID)
	if err != nil || idt.Nonce != ls.Nonce {
		s.log.Warn("ID-Token ungültig", "err", err)
		s.renderError(w, r, http.StatusBadRequest, "Die Anmeldung konnte nicht bestätigt werden.")
		return
	}
	var c claims
	if err := idt.Claims(&c); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Die Anmeldung konnte nicht gelesen werden.")
		return
	}
	roles := c.RealmAccess.Roles
	// Keycloak legt Realm-Rollen standardmäßig nur ins Access-Token.
	if at, err := p.Verifier(&oidc.Config{SkipClientIDCheck: true}).Verify(r.Context(), tok.AccessToken); err == nil {
		var ac claims
		if at.Claims(&ac) == nil && ac.Sub == c.Sub && ac.Azp == s.cfg.OIDCClientID {
			roles = append(roles, ac.RealmAccess.Roles...)
		}
	}
	email := strings.ToLower(strings.TrimSpace(c.Email))
	if email == "" {
		s.renderError(w, r, http.StatusForbidden, "Dein Keycloak-Konto hat keine E-Mail-Adresse. Sie wird für die Kostenzuordnung benötigt.")
		return
	}
	name := strings.TrimSpace(c.Name)
	if name == "" {
		name = c.PreferredUsername
	}
	canUse, isAdmin := slices.Contains(roles, s.cfg.AccessRole), slices.Contains(roles, s.cfg.AdminRole)
	if !canUse && !isAdmin {
		s.log.Info("Anmeldung ohne Rolle abgelehnt", "user", email)
		s.renderError(w, r, http.StatusForbidden, "Dir fehlt die Rolle "+s.cfg.AccessRole+". Bitte wende dich an einen Administrator.")
		return
	}
	if err := s.st.UpsertUser(r.Context(), c.Sub, email, name); err != nil {
		s.serverError(w, r, err)
		return
	}
	id := keys.Token()
	se := store.Session{Sub: c.Sub, Email: email, Name: name, CanUse: canUse, IsAdmin: isAdmin, CSRF: keys.Token(), IDToken: rawID,
		ExpiresAt: time.Now().Add(s.cfg.SessionTTL)}
	if err := s.st.CreateSession(r.Context(), keys.Hash(id), se); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, Secure: s.cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode, Expires: se.ExpiresAt})
	s.log.Info("Anmeldung", "user", email, "admin", isAdmin)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, se *store.Session) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.st.DeleteSession(r.Context(), keys.Hash(c.Value))
	}
	s.clearCookie(w, sessionCookie)
	target := "/"
	if _, _, err := s.oidcClient(r.Context()); err == nil && s.endSession != "" {
		v := url.Values{"post_logout_redirect_uri": {s.cfg.PublicURL.String() + "/"}, "client_id": {s.cfg.OIDCClientID}}
		if se.IDToken != "" {
			v.Set("id_token_hint", se.IDToken)
		}
		target = s.endSession + "?" + v.Encode()
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// session liefert die Sitzung zur Anfrage oder ErrNotFound.
func (s *Server) session(r *http.Request) (*store.Session, []byte, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, nil, store.ErrNotFound
	}
	h := keys.Hash(c.Value)
	se, err := s.st.GetSession(r.Context(), h)
	return se, h, err
}

type pageHandler func(w http.ResponseWriter, r *http.Request, se *store.Session)

// requireSession leitet ohne Sitzung zum Login und prüft bei POST das CSRF-Token.
func (s *Server) requireSession(admin bool, h pageHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		se, _, err := s.session(r)
		if errors.Is(err, store.ErrNotFound) {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login", http.StatusFound)
			} else {
				s.renderError(w, r, http.StatusUnauthorized, "Deine Sitzung ist abgelaufen. Bitte neu anmelden.")
			}
			return
		}
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if r.Method == http.MethodPost && !s.validPost(r, se) {
			s.renderError(w, r, http.StatusForbidden, "Die Anfrage war ungültig (Sicherheitsprüfung). Bitte Seite neu laden.")
			return
		}
		if admin && !se.IsAdmin {
			s.renderError(w, r, http.StatusForbidden, "Dieser Bereich ist nur für Administratoren ("+s.cfg.AdminRole+").")
			return
		}
		h(w, r, se)
	}
}

func (s *Server) validPost(r *http.Request, se *store.Session) bool {
	if o := r.Header.Get("Origin"); o != "" && o != "null" {
		if u, err := url.Parse(o); err != nil || u.Scheme != s.cfg.PublicURL.Scheme || u.Host != s.cfg.PublicURL.Host {
			return false
		}
	}
	return hmac.Equal([]byte(r.PostFormValue("csrf")), []byte(se.CSRF))
}

// ---------- signierte Cookies ----------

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
