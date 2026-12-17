package app

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Martj89/wingman-api-gateway/internal/config"
	"github.com/Martj89/wingman-api-gateway/internal/store"
	"github.com/Martj89/wingman-api-gateway/internal/web"
)

// fakeKeycloak ist ein minimaler OIDC-Anbieter mit PKCE-Prüfung.
type fakeKeycloak struct {
	srv    *httptest.Server
	signer jose.Signer
	pub    jose.JSONWebKey

	mu    sync.Mutex
	codes map[string]grant // code -> Anmeldung
}

type grant struct {
	sub, email, name string
	roles            []string
	nonce, challenge string
	idExtra          map[string]any // zusätzliche Claims im ID-Token
}

func newFakeKeycloak(t *testing.T) *fakeKeycloak {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeKeycloak{signer: signer, pub: jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}, codes: map[string]grant{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	iss := f.issuer()
	mux.HandleFunc("/realms/test/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": iss, "authorization_endpoint": iss + "/auth", "token_endpoint": iss + "/token",
			"jwks_uri": iss + "/jwks", "end_session_endpoint": iss + "/logout",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/realms/test/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{f.pub}})
	})
	mux.HandleFunc("/realms/test/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		g, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		now := time.Now().Unix()
		base := map[string]any{"iss": iss, "sub": g.sub, "iat": now, "exp": now + 300}
		id := merge(merge(base, map[string]any{"aud": "gateway", "nonce": g.nonce, "email": g.email, "name": g.name}), g.idExtra)
		at := merge(base, map[string]any{"aud": "account", "azp": "gateway", "realm_access": map[string]any{"roles": g.roles}})
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": f.sign(t, at), "id_token": f.sign(t, id), "token_type": "Bearer", "expires_in": 300})
	})
	return f
}

func (f *fakeKeycloak) issuer() string { return f.srv.URL + "/realms/test" }

func (f *fakeKeycloak) sign(t *testing.T, claims map[string]any) string {
	b, _ := json.Marshal(claims)
	obj, err := f.signer.Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := obj.CompactSerialize()
	return s
}

func merge(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// env ist ein vollständiger Aufbau: Keycloak-Attrappe, Plattform-Attrappe, Gateway.
type env struct {
	t        *testing.T
	kc       *fakeKeycloak
	gw       *httptest.Server
	st       *store.Store
	upstream chan http.Header
	scopes   []string
}

func newEnv(t *testing.T, opts ...func(*config.Config)) *env {
	e := &env{t: t, kc: newFakeKeycloak(t), upstream: make(chan http.Header, 10)}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.upstream <- r.Header.Clone()
		w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(up.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e.st = st

	var h http.Handler
	e.gw = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(e.gw.Close)
	pub, _ := url.Parse(e.gw.URL)
	upURL, _ := url.Parse(up.URL)
	cfg := &config.Config{
		PublicURL: pub, UpstreamURL: upURL,
		OIDCIssuer: e.kc.issuer(), OIDCClientID: "gateway", OIDCClientSecret: "geheim",
		SessionSecret: []byte(strings.Repeat("s", 32)), SessionTTL: time.Hour,
		AccessRole: "access_wingman", AdminRole: "wingman_api_admin",
		MaxKeysPerUser: 3, MaxKeyDays: 365, DefaultKeyDays: 90,
		OIDCScopes: []string{"openid", "profile", "email"}, OIDCRolesClaims: []string{"realm_access.roles"},
		OIDCEmailClaim: "email", OIDCNameClaim: "name",
	}
	for _, o := range opts {
		o(cfg)
	}
	log := slog.New(slog.DiscardHandler)
	ui, err := web.New(cfg, st, log)
	if err != nil {
		t.Fatal(err)
	}
	ui.WithUI(fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><title>App</title>")},
		"assets/app-123.js": {Data: []byte("console.log(1)")},
	})
	e.scopes = cfg.OIDCScopes
	h = handler(cfg, st, log, ui)
	return e
}

func noRedirect() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// browser ist ein angemeldeter Benutzer mit eigenem Cookie-Speicher.
type browser struct {
	e    *env
	c    *http.Client
	csrf string
}

// login spielt den OIDC-Ablauf durch und liefert die Weiterleitung nach dem Callback.
func (e *env) login(sub, email, name string, roles ...string) (*browser, string) {
	return e.loginWith(grant{sub: sub, email: email, name: name, roles: roles})
}

func (e *env) loginWith(g grant) (*browser, string) {
	t := e.t
	c := noRedirect()
	res, err := c.Get(e.gw.URL + "/login")
	if err != nil || res.StatusCode != http.StatusFound {
		t.Fatalf("/login: %v %v", res, err)
	}
	auth, _ := url.Parse(res.Header.Get("Location"))
	q := auth.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
		t.Fatalf("PKCE/Nonce fehlt: %s", auth)
	}
	if q.Get("scope") != strings.Join(e.scopes, " ") {
		t.Fatalf("Scopes: %q", q.Get("scope"))
	}
	code := "code-" + g.sub
	g.nonce, g.challenge = q.Get("nonce"), q.Get("code_challenge")
	e.kc.mu.Lock()
	e.kc.codes[code] = g
	e.kc.mu.Unlock()
	res, err = c.Get(e.gw.URL + "/callback?code=" + code + "&state=" + url.QueryEscape(q.Get("state")))
	if err != nil {
		t.Fatal(err)
	}
	b := &browser{e: e, c: c}
	loc := res.Header.Get("Location")
	if loc == "/" {
		var me struct {
			CSRF string `json:"csrf"`
		}
		if st := b.call("GET", "/api/me", nil, &me); st != 200 || me.CSRF == "" {
			t.Fatalf("/api/me: %d", st)
		}
		b.csrf = me.CSRF
	}
	return b, loc
}

func (e *env) mustLogin(sub, email, name string, roles ...string) *browser {
	b, loc := e.login(sub, email, name, roles...)
	if loc != "/" {
		e.t.Fatalf("Anmeldung von %s: %s", email, loc)
	}
	return b
}

// call sendet eine API-Anfrage mit CSRF-Header und liest die JSON-Antwort.
func (b *browser) call(method, path string, body any, out any) int {
	return b.callWith(method, path, body, out, map[string]string{"X-CSRF-Token": b.csrf, "Origin": b.e.gw.URL})
}

func (b *browser) callWith(method, path string, body any, out any, headers map[string]string) int {
	var rd io.Reader
	if body != nil {
		buf, _ := json.Marshal(body)
		rd = bytes.NewReader(buf)
	}
	req, _ := http.NewRequest(method, b.e.gw.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	if out != nil {
		json.NewDecoder(res.Body).Decode(out)
	}
	return res.StatusCode
}

type apiErr struct {
	Error string `json:"error"`
}

type keyOut struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	UserEmail string `json:"userEmail"`
}

func (b *browser) createKey(name string) (string, string) {
	var out struct {
		Key    keyOut `json:"key"`
		Secret string `json:"secret"`
	}
	if st := b.call("POST", "/api/keys", map[string]any{"name": name, "days": 30}, &out); st != 201 {
		b.e.t.Fatalf("Schlüssel erstellen: %d", st)
	}
	if !strings.HasPrefix(out.Secret, "wmk_") || out.Key.ID == "" || out.Key.Status != "active" {
		b.e.t.Fatalf("Antwort: %+v", out)
	}
	return out.Key.ID, out.Secret
}

func (b *browser) keys(path string) []keyOut {
	var out []keyOut
	if st := b.call("GET", path, nil, &out); st != 200 {
		b.e.t.Fatalf("%s: %d", path, st)
	}
	return out
}

func (e *env) api(key string) int {
	req, _ := http.NewRequest("GET", e.gw.URL+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("X-Forwarded-User", "boss@example.org")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestEndToEnd(t *testing.T) {
	e := newEnv(t)
	anon := &browser{e: e, c: noRedirect()}

	// Ohne Sitzung: Seiten leiten zum Login, die API antwortet 401, /fehler ist öffentlich.
	for _, p := range []string{"/", "/verwaltung", "/protokoll"} {
		res, _ := anon.c.Get(e.gw.URL + p)
		if res.StatusCode != 302 || res.Header.Get("Location") != "/login" {
			t.Fatalf("%s ohne Login: %d %s", p, res.StatusCode, res.Header.Get("Location"))
		}
	}
	if st := anon.call("GET", "/api/keys", nil, nil); st != 401 {
		t.Fatalf("API ohne Login: %d", st)
	}
	if res, _ := anon.c.Get(e.gw.URL + "/fehler?grund=x"); res.StatusCode != 200 {
		t.Fatalf("/fehler: %d", res.StatusCode)
	}

	// Ohne Rolle: Weiterleitung zur Fehlerseite mit Code.
	if _, loc := e.login("u0", "nobody@example.org", "Niemand"); loc != "/fehler?grund=keine_rolle" {
		t.Fatalf("ohne Rolle: %s", loc)
	}

	anna := e.mustLogin("u1", "Anna@Example.org", "Anna", "access_wingman")
	var me map[string]any
	anna.call("GET", "/api/me", nil, &me)
	if me["chatUrl"] != "" {
		t.Fatalf("chatUrl ohne CHAT_URL: %v", me["chatUrl"])
	}
	if me["email"] != "anna@example.org" || me["canUse"] != true || me["isAdmin"] != false || me["maxKeys"] != float64(3) {
		t.Fatalf("/api/me: %v", me)
	}

	// Seite und Assets mit Sitzung, Sicherheitsheader gesetzt.
	res, _ := anna.c.Get(e.gw.URL + "/")
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "<title>App") {
		t.Fatalf("Startseite: %d", res.StatusCode)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP: %q", csp)
	}
	if h := res.Header.Get("Strict-Transport-Security"); h != "max-age=31536000" {
		t.Fatalf("HSTS: %q", h)
	}
	if res, _ := anon.c.Get(e.gw.URL + "/assets/app-123.js"); res.StatusCode != 200 || !strings.Contains(res.Header.Get("Cache-Control"), "immutable") {
		t.Fatalf("Asset: %d %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}

	keyID, key := anna.createKey("Annas Testschlüssel")

	// Schlüssel funktioniert, Identität = Anna (klein geschrieben), Fälschung entfernt.
	if code := e.api(key); code != 200 {
		t.Fatalf("API mit Schlüssel: %d", code)
	}
	if h := <-e.upstream; h.Get("X-Forwarded-User") != "anna@example.org" || len(h.Values("X-Forwarded-User")) != 1 {
		t.Fatalf("Identität: %v", h.Values("X-Forwarded-User"))
	}

	// CSRF: ohne Token, mit falschem Token, fremder Herkunft oder ohne JSON abgelehnt.
	body1 := map[string]any{"name": "x", "days": 30}
	if st := anna.callWith("POST", "/api/keys", body1, nil, map[string]string{"Origin": e.gw.URL}); st != 403 {
		t.Fatalf("ohne CSRF: %d", st)
	}
	if st := anna.callWith("POST", "/api/keys", body1, nil, map[string]string{"X-CSRF-Token": "falsch"}); st != 403 {
		t.Fatalf("falsches CSRF: %d", st)
	}
	if st := anna.callWith("POST", "/api/keys", body1, nil, map[string]string{"X-CSRF-Token": anna.csrf, "Origin": "https://evil.example"}); st != 403 {
		t.Fatalf("fremde Herkunft: %d", st)
	}
	req, _ := http.NewRequest("POST", e.gw.URL+"/api/keys", strings.NewReader("name=x&days=30"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", anna.csrf)
	if r, _ := anna.c.Do(req); r.StatusCode != 415 {
		t.Fatalf("Formular statt JSON: %d", r.StatusCode)
	}

	// Ungültige Eingaben.
	var ae apiErr
	if st := anna.call("POST", "/api/keys", map[string]any{"name": "x", "days": 9999}, &ae); st != 400 || !strings.Contains(ae.Error, "Laufzeit") {
		t.Fatalf("ungültige Laufzeit: %d %v", st, ae)
	}
	if st := anna.call("POST", "/api/keys", map[string]any{"name": " ", "days": 30}, &ae); st != 400 {
		t.Fatalf("leerer Name: %d", st)
	}

	// Ben ist kein Admin und kann Annas Schlüssel weder sehen noch ändern.
	ben := e.mustLogin("u2", "ben@example.org", "Ben", "access_wingman")
	if st := ben.call("GET", "/api/admin/keys", nil, nil); st != 403 {
		t.Fatalf("Ben Admin-API: %d", st)
	}
	if st := ben.call("POST", "/api/keys/"+keyID+"/revoke", nil, nil); st != 404 {
		t.Fatalf("Ben widerruft Annas Schlüssel: %d", st)
	}
	if st := ben.call("DELETE", "/api/keys/"+keyID, nil, nil); st != 404 {
		t.Fatalf("Ben löscht Annas Schlüssel: %d", st)
	}
	if code := e.api(key); code != 200 {
		t.Fatalf("Annas Schlüssel nach Bens Versuchen: %d", code)
	}
	<-e.upstream
	if len(ben.keys("/api/keys")) != 0 {
		t.Fatal("Ben sieht fremde Schlüssel")
	}

	// Limit pro Benutzer (3).
	ben.createKey("a")
	ben.createKey("b")
	ben.createKey("c")
	if st := ben.call("POST", "/api/keys", body1, &ae); st != 409 || !strings.Contains(ae.Error, "bereits 3 aktive") {
		t.Fatalf("Limit: %d %v", st, ae)
	}

	// Admin (ohne access_wingman) sieht alle Schlüssel, sperrt und widerruft.
	admin := e.mustLogin("u9", "admin@example.org", "Admin", "wingman_api_admin")
	all := admin.keys("/api/admin/keys")
	if len(all) != 4 {
		t.Fatalf("Admin sieht %d Schlüssel, erwartet 4", len(all))
	}
	if found := admin.keys("/api/admin/keys?q=BEN@"); len(found) != 3 || found[0].UserEmail != "ben@example.org" {
		t.Fatalf("Suche: %+v", found)
	}
	if st := admin.call("POST", "/api/admin/users/u1/disable", map[string]string{"reason": "Test"}, nil); st != 200 {
		t.Fatalf("sperren: %d", st)
	}
	if code := e.api(key); code != 401 {
		t.Fatalf("gesperrter Benutzer: %d", code)
	}
	var users []struct {
		Sub            string `json:"sub"`
		Disabled       bool   `json:"disabled"`
		DisabledReason string `json:"disabledReason"`
		ActiveKeys     int    `json:"activeKeys"`
	}
	admin.call("GET", "/api/admin/users", nil, &users)
	for _, u := range users {
		if u.Sub == "u1" && (!u.Disabled || u.DisabledReason != "Test" || u.ActiveKeys != 1) {
			t.Fatalf("Benutzerliste: %+v", u)
		}
	}
	admin.call("POST", "/api/admin/users/u1/enable", nil, nil)
	if code := e.api(key); code != 200 {
		t.Fatalf("entsperrter Benutzer: %d", code)
	}
	<-e.upstream
	if st := admin.call("POST", "/api/admin/users/u9/disable", nil, &ae); st != 400 || !strings.Contains(ae.Error, "nicht selbst") {
		t.Fatalf("Selbstsperre: %d %v", st, ae)
	}
	if st := admin.call("POST", "/api/admin/keys/"+keyID+"/revoke", nil, nil); st != 204 {
		t.Fatalf("Admin-Widerruf: %d", st)
	}
	if code := e.api(key); code != 401 {
		t.Fatalf("vom Admin widerrufen: %d", code)
	}
	if st := admin.call("POST", "/api/admin/keys/"+keyID+"/revoke", nil, nil); st != 409 {
		t.Fatalf("doppelter Widerruf: %d", st)
	}
	if k := anna.keys("/api/keys"); len(k) != 1 || k[0].Status != "revoked" {
		t.Fatalf("Anna sieht den Widerruf nicht: %+v", k)
	}
	var ra struct {
		Revoked int `json:"revoked"`
	}
	if admin.call("POST", "/api/admin/users/u2/revoke-all", nil, &ra); ra.Revoked != 3 {
		t.Fatalf("alle widerrufen: %d", ra.Revoked)
	}
	if active := admin.keys("/api/admin/keys"); len(active) != 0 {
		t.Fatalf("noch %d aktive Schlüssel", len(active))
	}
	if closed := admin.keys("/api/admin/keys?all=1"); len(closed) != 4 {
		t.Fatalf("mit all=1: %d", len(closed))
	}
	// Admin ohne access_wingman darf keine eigenen Schlüssel erstellen.
	if st := admin.call("POST", "/api/keys", body1, &ae); st != 403 {
		t.Fatalf("Admin ohne Zugriffsrolle: %d", st)
	}

	// Löschen: eigener aktiver Schlüssel ist sofort ungültig und weg.
	delID, delKey := anna.createKey("Zum Löschen")
	if st := anna.call("DELETE", "/api/keys/"+delID, nil, nil); st != 204 {
		t.Fatalf("Löschen: %d", st)
	}
	if code := e.api(delKey); code != 401 {
		t.Fatalf("gelöschter Schlüssel: %d", code)
	}
	if k := anna.keys("/api/keys"); len(k) != 1 {
		t.Fatalf("nach Löschen noch %d Schlüssel", len(k))
	}
	// Admin löscht einen fremden widerrufenen Schlüssel.
	if st := admin.call("DELETE", "/api/admin/keys/"+keyID, nil, nil); st != 204 {
		t.Fatalf("Admin-Löschen: %d", st)
	}
	var audit []struct {
		Action string `json:"action"`
		Detail string `json:"detail"`
	}
	admin.call("GET", "/api/admin/audit", nil, &audit)
	joined := ""
	for _, a := range audit {
		joined += a.Action + "|" + a.Detail + "\n"
	}
	for _, want := range []string{"Schlüssel erstellt", "Benutzer gesperrt", "Schlüssel widerrufen (Admin)", "Schlüssel gelöscht|Zum Löschen", "Schlüssel gelöscht (Admin)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("Protokoll ohne %q:\n%s", want, joined)
		}
	}

	// Abmelden nennt die Keycloak-Abmeldung und beendet die Sitzung.
	var lo struct {
		Redirect string `json:"redirect"`
	}
	if st := anna.call("POST", "/api/logout", nil, &lo); st != 200 || !strings.HasPrefix(lo.Redirect, e.kc.issuer()+"/logout?") || !strings.Contains(lo.Redirect, "id_token_hint") {
		t.Fatalf("Logout: %d %s", st, lo.Redirect)
	}
	if st := anna.call("GET", "/api/me", nil, nil); st != 401 {
		t.Fatalf("Sitzung nach Logout: %d", st)
	}
}

func TestCallbackRejectsWrongState(t *testing.T) {
	e := newEnv(t)
	c := noRedirect()
	c.Get(e.gw.URL + "/login")
	res, _ := c.Get(e.gw.URL + "/callback?code=x&state=falsch")
	if res.StatusCode != 302 || res.Header.Get("Location") != "/fehler?grund=abgelaufen" {
		t.Fatalf("falscher State: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestOIDCConfig(t *testing.T) {
	me := func(b *browser) map[string]any {
		var m map[string]any
		b.call("GET", "/api/me", nil, &m)
		return m
	}

	t.Run("Gruppen im ID-Token, eigene Claims", func(t *testing.T) {
		e := newEnv(t, func(c *config.Config) {
			c.OIDCScopes = []string{"openid", "groups", "mail"}
			c.OIDCRolesClaims = []string{"groups", "resource_access.gateway.roles"}
			c.OIDCEmailClaim, c.OIDCNameClaim = "upn", "display.name"
			c.AccessRole, c.AdminRole = "wingman-users", "wingman-admins"
		})
		// Realm-Rollen zählen hier nicht mehr.
		if _, loc := e.loginWith(grant{sub: "x", email: "x@example.org", roles: []string{"wingman-users"}, idExtra: map[string]any{"upn": "x@example.org"}}); loc != "/fehler?grund=keine_rolle" {
			t.Fatalf("Realm-Rolle trotz groups: %s", loc)
		}
		b, loc := e.loginWith(grant{sub: "g", email: "falsch@example.org", idExtra: map[string]any{
			"upn": "Grete@Example.org", "display": map[string]any{"name": "Grete G."}, "groups": []any{"wingman-users", "andere"},
		}})
		if loc != "/" {
			t.Fatalf("Login mit Gruppe: %s", loc)
		}
		if m := me(b); m["email"] != "grete@example.org" || m["name"] != "Grete G." || m["canUse"] != true || m["isAdmin"] != false {
			t.Fatalf("/api/me: %v", m)
		}
		// Client-Rolle als Objekt-Pfad, Rollen als Text mit Leerzeichen.
		b, loc = e.loginWith(grant{sub: "a", idExtra: map[string]any{
			"upn": "admin@example.org", "resource_access": map[string]any{"gateway": map[string]any{"roles": "wingman-admins extra"}},
		}})
		if m := me(b); loc != "/" || m["isAdmin"] != true || m["canUse"] != false {
			t.Fatalf("Admin über Client-Rolle: %s %v", loc, m)
		}
		// Fehlt der E-Mail-Claim, gibt es keine Anmeldung.
		if _, loc := e.loginWith(grant{sub: "n", email: "n@example.org", idExtra: map[string]any{"groups": []any{"wingman-users"}}}); loc != "/fehler?grund=keine_email" {
			t.Fatalf("ohne upn: %s", loc)
		}
	})

	t.Run("jeder Angemeldete, bestätigte E-Mail, ohne Abmeldung beim Anbieter", func(t *testing.T) {
		e := newEnv(t, func(c *config.Config) {
			c.AccessRole = "*"
			c.OIDCRequireEmailVerified = true
			c.OIDCLogoutURL = "off"
		})
		if _, loc := e.loginWith(grant{sub: "u", email: "u@example.org", idExtra: map[string]any{"email_verified": false}}); loc != "/fehler?grund=email_unbestaetigt" {
			t.Fatalf("unbestätigt: %s", loc)
		}
		b, loc := e.loginWith(grant{sub: "v", email: "v@example.org", idExtra: map[string]any{"email_verified": true}})
		if m := me(b); loc != "/" || m["canUse"] != true || m["isAdmin"] != false {
			t.Fatalf("ohne Rolle mit *: %s %v", loc, m)
		}
		b.createKey("geht")
		var lo struct {
			Redirect string `json:"redirect"`
		}
		if b.call("POST", "/api/logout", nil, &lo); lo.Redirect != "/" {
			t.Fatalf("Logout ohne Anbieter: %q", lo.Redirect)
		}
	})

	t.Run("eigene Abmeldeadresse", func(t *testing.T) {
		e := newEnv(t, func(c *config.Config) { c.OIDCLogoutURL = "https://idp.example.org/logout" })
		b := e.mustLogin("u1", "a@example.org", "A", "access_wingman")
		var lo struct {
			Redirect string `json:"redirect"`
		}
		if b.call("POST", "/api/logout", nil, &lo); !strings.HasPrefix(lo.Redirect, "https://idp.example.org/logout?") {
			t.Fatalf("Logout: %q", lo.Redirect)
		}
	})
}
