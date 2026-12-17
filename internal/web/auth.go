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
	csrfHeader    = "X-CSRF-Token"
)

// oidcClient lädt die OIDC-Konfiguration (Discovery) beim ersten Bedarf, damit das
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

// loginFailed leitet zur öffentlichen Fehlerseite der Oberfläche. Übergeben
// wird nur ein Code; den Text wählt die Oberfläche, damit niemand per Link
// beliebige Meldungen einschleusen kann.
func loginFailed(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/fehler?grund="+url.QueryEscape(code), http.StatusFound)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	_, oc, err := s.oidcClient(r.Context())
	if err != nil {
		s.log.Error("Keycloak nicht erreichbar", "err", err)
		loginFailed(w, r, "keycloak")
		return
	}
	ls := loginState{State: keys.Token(), Nonce: keys.Token(), Verifier: oauth2.GenerateVerifier(), Expires: time.Now().Add(10 * time.Minute).Unix()}
	s.setSigned(w, loginCookie, ls, 10*time.Minute)
	http.Redirect(w, r, oc.AuthCodeURL(ls.State, oidc.Nonce(ls.Nonce), oauth2.S256ChallengeOption(ls.Verifier)), http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	var ls loginState
	ok := s.getSigned(r, loginCookie, &ls)
	s.clearCookie(w, loginCookie)
	q := r.URL.Query()
	if q.Get("error") != "" {
		loginFailed(w, r, "abgebrochen")
		return
	}
	if !ok || ls.Expires < time.Now().Unix() || q.Get("state") == "" || !hmac.Equal([]byte(q.Get("state")), []byte(ls.State)) {
		loginFailed(w, r, "abgelaufen")
		return
	}
	p, oc, err := s.oidcClient(r.Context())
	if err != nil {
		loginFailed(w, r, "keycloak")
		return
	}
	tok, err := oc.Exchange(r.Context(), q.Get("code"), oauth2.VerifierOption(ls.Verifier))
	if err != nil {
		s.log.Warn("Code-Austausch fehlgeschlagen", "err", err)
		loginFailed(w, r, "fehlgeschlagen")
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: s.cfg.OIDCClientID}).Verify(r.Context(), rawID)
	if err != nil || idt.Nonce != ls.Nonce {
		s.log.Warn("ID-Token ungültig", "err", err)
		loginFailed(w, r, "fehlgeschlagen")
		return
	}
	var idc map[string]any
	if err := idt.Claims(&idc); err != nil {
		loginFailed(w, r, "fehlgeschlagen")
		return
	}
	sub := idt.Subject
	sources := []map[string]any{idc}
	// Keycloak legt Realm-Rollen standardmäßig nur ins Access-Token. Es zählt
	// nur, wenn es ein gültiges JWT dieses Anbieters für diesen Client ist.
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
			s.log.Warn("Userinfo nicht lesbar", "err", err)
			loginFailed(w, r, "fehlgeschlagen")
			return
		}
		sources = append(sources, uc)
	}
	// first liefert den ersten nicht leeren Text-Claim (ID-Token, Access-Token, Userinfo).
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
		s.log.Info("Anmeldung ohne E-Mail abgelehnt", "sub", sub, "claim", s.cfg.OIDCEmailClaim)
		loginFailed(w, r, "keine_email")
		return
	}
	if s.cfg.OIDCRequireEmailVerified && !slices.ContainsFunc(sources, func(m map[string]any) bool { return claimTrue(m, "email_verified") }) {
		s.log.Info("Anmeldung mit unbestätigter E-Mail abgelehnt", "user", email)
		loginFailed(w, r, "email_unbestaetigt")
		return
	}
	name := first(s.cfg.OIDCNameClaim)
	if name == "" {
		name = first("preferred_username")
	}
	canUse := s.cfg.AccessRole == "*" || slices.Contains(roles, s.cfg.AccessRole)
	isAdmin := slices.Contains(roles, s.cfg.AdminRole)
	if !canUse && !isAdmin {
		s.log.Info("Anmeldung ohne Rolle abgelehnt", "user", email, "rollen", len(roles))
		loginFailed(w, r, "keine_rolle")
		return
	}
	if err := s.st.UpsertUser(r.Context(), sub, email, name); err != nil {
		s.log.Error("Benutzer nicht gespeichert", "err", err)
		loginFailed(w, r, "fehlgeschlagen")
		return
	}
	id := keys.Token()
	se := store.Session{Sub: sub, Email: email, Name: name, CanUse: canUse, IsAdmin: isAdmin, CSRF: keys.Token(), IDToken: rawID,
		ExpiresAt: time.Now().Add(s.cfg.SessionTTL)}
	if err := s.st.CreateSession(r.Context(), keys.Hash(id), se); err != nil {
		s.log.Error("Sitzung nicht gespeichert", "err", err)
		loginFailed(w, r, "fehlgeschlagen")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, Secure: s.cfg.SecureCookies(),
		SameSite: http.SameSiteLaxMode, Expires: se.ExpiresAt})
	s.log.Info("Anmeldung", "user", email, "admin", isAdmin)
	http.Redirect(w, r, "/", http.StatusFound)
}

// apiLogout beendet die Sitzung und nennt die Abmeldeadresse des Anbieters.
func (s *Server) apiLogout(w http.ResponseWriter, r *http.Request, se *store.Session) {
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
	writeJSON(w, http.StatusOK, map[string]string{"redirect": target})
}

// session liefert die Sitzung zur Anfrage oder ErrNotFound.
func (s *Server) session(r *http.Request) (*store.Session, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, store.ErrNotFound
	}
	return s.st.GetSession(r.Context(), keys.Hash(c.Value))
}

type apiHandler func(w http.ResponseWriter, r *http.Request, se *store.Session)

// api schützt einen API-Endpunkt: Sitzung nötig, bei Änderungen CSRF-Header
// und passende Herkunft, für Admin-Endpunkte die Admin-Rolle.
func (s *Server) api(admin bool, h apiHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		se, err := s.session(r)
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusUnauthorized, "Deine Sitzung ist abgelaufen. Bitte neu anmelden.")
			return
		}
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		if r.Method != http.MethodGet && !s.validWrite(r, se) {
			apiError(w, http.StatusForbidden, "Sicherheitsprüfung fehlgeschlagen. Bitte Seite neu laden.")
			return
		}
		if admin && !se.IsAdmin {
			apiError(w, http.StatusForbidden, "Nur für Administratoren ("+s.cfg.AdminRole+").")
			return
		}
		h(w, r, se)
	}
}

// requirePage liefert die Oberfläche nur mit Sitzung aus, sonst geht es zum Login.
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
