package app

import (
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
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Martj89/wingman-api-gateway/internal/config"
	"github.com/Martj89/wingman-api-gateway/internal/store"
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
		id := merge(base, map[string]any{"aud": "gateway", "nonce": g.nonce, "email": g.email, "name": g.name})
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
}

func newEnv(t *testing.T) *env {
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
	}
	h, err = Handler(cfg, st, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// browser ist ein angemeldeter Benutzer mit eigenem Cookie-Speicher.
type browser struct {
	e    *env
	c    *http.Client
	csrf string
}

func (e *env) login(sub, email, name string, roles ...string) *browser {
	t := e.t
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Get(e.gw.URL + "/login")
	if err != nil || res.StatusCode != http.StatusFound {
		t.Fatalf("/login: %v %v", res, err)
	}
	auth, _ := url.Parse(res.Header.Get("Location"))
	q := auth.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
		t.Fatalf("PKCE/Nonce fehlt: %s", auth)
	}
	code := "code-" + sub
	e.kc.mu.Lock()
	e.kc.codes[code] = grant{sub: sub, email: email, name: name, roles: roles, nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	e.kc.mu.Unlock()
	res, err = c.Get(e.gw.URL + "/callback?code=" + code + "&state=" + url.QueryEscape(q.Get("state")))
	if err != nil {
		t.Fatal(err)
	}
	b := &browser{e: e, c: c}
	if res.StatusCode == http.StatusFound {
		page := b.get("/")
		m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("kein CSRF-Token auf der Seite:\n%s", page)
		}
		b.csrf = m[1]
	} else {
		body, _ := io.ReadAll(res.Body)
		b.csrf = "status:" + res.Status + ":" + string(body)
	}
	return b
}

func (b *browser) get(path string) string {
	res, err := b.c.Get(b.e.gw.URL + path)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.Status + "\n" + string(body)
}

func (b *browser) post(path string, form url.Values) *http.Response {
	if form == nil {
		form = url.Values{}
	}
	if !form.Has("csrf") {
		form.Set("csrf", b.csrf)
	}
	req, _ := http.NewRequest("POST", b.e.gw.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", b.e.gw.URL)
	res, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	res.Body.Close()
	return res
}

func (b *browser) createKey(name string) string {
	res := b.post("/keys", url.Values{"name": {name}, "days": {"30"}})
	if res.StatusCode != http.StatusSeeOther {
		b.e.t.Fatalf("Schlüssel erstellen: %s", res.Status)
	}
	page := b.get("/")
	m := regexp.MustCompile(`id="new-key">(wmk_[a-z2-7]+)<`).FindStringSubmatch(page)
	if m == nil {
		b.e.t.Fatalf("neuer Schlüssel wird nicht angezeigt:\n%s", page)
	}
	if again := b.get("/"); strings.Contains(again, m[1]) {
		b.e.t.Fatal("Schlüssel wird ein zweites Mal angezeigt")
	}
	return m[1]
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

	// Ohne Sitzung: Weiterleitung zum Login.
	if s := (&browser{e: e, c: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}).get("/"); !strings.HasPrefix(s, "302") {
		t.Fatalf("ohne Login: %s", s[:40])
	}

	// Ohne Rolle: abgewiesen.
	nobody := e.login("u0", "nobody@example.org", "Niemand")
	if !strings.Contains(nobody.csrf, "403") || !strings.Contains(nobody.csrf, "access_wingman") {
		t.Fatalf("ohne Rolle: %s", nobody.csrf)
	}

	anna := e.login("u1", "Anna@Example.org", "Anna", "access_wingman")
	key := anna.createKey("Annas Testschlüssel")

	// Schlüssel funktioniert, Identität = Anna (klein geschrieben), Fälschung entfernt.
	if code := e.api(key); code != 200 {
		t.Fatalf("API mit Schlüssel: %d", code)
	}
	if h := <-e.upstream; h.Get("X-Forwarded-User") != "anna@example.org" || len(h.Values("X-Forwarded-User")) != 1 {
		t.Fatalf("Identität: %v", h.Values("X-Forwarded-User"))
	}

	// Sicherheitsheader auf der Oberfläche.
	res, _ := anna.c.Get(e.gw.URL + "/")
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, e.kc.srv.URL) {
		t.Fatalf("CSP: %q", csp)
	}
	res.Body.Close()

	// CSRF: ohne gültiges Token und von fremder Herkunft abgelehnt.
	if r := anna.post("/keys", url.Values{"name": {"x"}, "days": {"30"}, "csrf": {"falsch"}}); r.StatusCode != 403 {
		t.Fatalf("falsches CSRF: %s", r.Status)
	}
	req, _ := http.NewRequest("POST", e.gw.URL+"/keys", strings.NewReader(url.Values{"name": {"x"}, "days": {"30"}, "csrf": {anna.csrf}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if r, _ := anna.c.Do(req); r.StatusCode != 403 {
		t.Fatalf("fremde Herkunft: %s", r.Status)
	}

	// Ungültige Laufzeit wird abgewiesen.
	anna.post("/keys", url.Values{"name": {"x"}, "days": {"9999"}})
	if p := anna.get("/"); !strings.Contains(p, "Ungültige Laufzeit") {
		t.Fatal("ungültige Laufzeit nicht gemeldet")
	}

	// Ben ist kein Admin: kein Zugriff auf die Verwaltung, kann Annas Schlüssel nicht widerrufen.
	ben := e.login("u2", "ben@example.org", "Ben", "access_wingman")
	if p := ben.get("/admin"); !strings.HasPrefix(p, "403") {
		t.Fatalf("Ben /admin: %s", p[:40])
	}
	keysOfAnna, _ := e.st.ListKeys(t.Context(), store.KeyFilter{UserSub: "u1"})
	annaKeyID := keysOfAnna[0].ID
	ben.post("/keys/"+annaKeyID+"/revoke", nil)
	if p := ben.get("/"); !strings.Contains(p, "nicht gefunden") {
		t.Fatal("Ben bekommt keinen Fehler beim fremden Widerruf")
	}
	if code := e.api(key); code != 200 {
		t.Fatalf("Annas Schlüssel nach Bens Versuch: %d", code)
	}
	<-e.upstream
	if p := ben.get("/"); strings.Contains(p, "Annas Testschlüssel") {
		t.Fatal("Ben sieht Annas Schlüssel")
	}

	// Limit pro Benutzer (3).
	ben.createKey("a")
	ben.createKey("b")
	ben.createKey("c")
	ben.post("/keys", url.Values{"name": {"d"}, "days": {"30"}})
	if p := ben.get("/"); !strings.Contains(p, "bereits 3 aktive") {
		t.Fatal("Limit nicht gemeldet")
	}

	// Admin (ohne access_wingman) sieht alle Schlüssel, sperrt und widerruft.
	admin := e.login("u9", "admin@example.org", "Admin", "wingman_api_admin")
	if p := admin.get("/admin"); !strings.Contains(p, "Annas Testschlüssel") || !strings.Contains(p, "ben@example.org") {
		t.Fatal("Admin sieht nicht alle Schlüssel")
	}
	admin.post("/admin/users/u1/disable", url.Values{"reason": {"Test"}})
	if code := e.api(key); code != 401 {
		t.Fatalf("gesperrter Benutzer: %d", code)
	}
	admin.post("/admin/users/u1/enable", nil)
	if code := e.api(key); code != 200 {
		t.Fatalf("entsperrter Benutzer: %d", code)
	}
	<-e.upstream
	admin.post("/admin/keys/"+annaKeyID+"/revoke", nil)
	if code := e.api(key); code != 401 {
		t.Fatalf("vom Admin widerrufen: %d", code)
	}
	if p := anna.get("/"); !strings.Contains(p, "widerrufen") {
		t.Fatal("Anna sieht den Widerruf nicht")
	}
	admin.post("/admin/users/u2/revoke-all", nil)
	if p := admin.get("/admin"); !strings.Contains(p, "3 Schlüssel von ben@example.org widerrufen") {
		t.Fatal("Alle widerrufen nicht bestätigt")
	}
	if p := admin.get("/admin/audit"); !strings.Contains(p, "Benutzer gesperrt") || !strings.Contains(p, "Schlüssel erstellt") {
		t.Fatal("Protokoll unvollständig")
	}
	// Admin kann sich nicht selbst sperren.
	admin.post("/admin/users/u9/disable", nil)
	if p := admin.get("/admin"); !strings.Contains(p, "nicht selbst sperren") {
		t.Fatal("Selbstsperre nicht verhindert")
	}
	// Admin ohne access_wingman darf keine eigenen Schlüssel erstellen.
	admin.post("/keys", url.Values{"name": {"x"}, "days": {"30"}})
	if p := admin.get("/"); !strings.Contains(p, "fehlt die Rolle") {
		t.Fatal("Admin ohne Zugriffsrolle konnte Schlüssel erstellen")
	}

	// Löschen: Ben darf Annas Schlüssel nicht löschen.
	key2 := anna.createKey("Zum Löschen")
	keysOfAnna, _ = e.st.ListKeys(t.Context(), store.KeyFilter{UserSub: "u1", Query: "Zum Löschen"})
	delID := keysOfAnna[0].ID
	ben.post("/keys/"+delID+"/delete", nil)
	if code := e.api(key2); code != 200 {
		t.Fatalf("nach fremdem Löschversuch: %d", code)
	}
	<-e.upstream
	// Anna löscht ihren aktiven Schlüssel: sofort ungültig und aus der Liste verschwunden.
	anna.post("/keys/"+delID+"/delete", nil)
	if p := anna.get("/"); !strings.Contains(p, "„Zum Löschen“ gelöscht") || strings.Contains(p, "/keys/"+delID+"/") {
		t.Fatal("Löschen nicht bestätigt oder Schlüssel noch sichtbar")
	}
	if code := e.api(key2); code != 401 {
		t.Fatalf("gelöschter Schlüssel: %d", code)
	}
	// Admin löscht einen widerrufenen Schlüssel von Ben und bleibt im Filter.
	bensKeys, _ := e.st.ListKeys(t.Context(), store.KeyFilter{UserSub: "u2", IncludeClosed: true})
	r := admin.post("/admin/keys/"+bensKeys[0].ID+"/delete", url.Values{"return": {"/admin?q=ben&all=1"}})
	if loc := r.Header.Get("Location"); loc != "/admin?q=ben&all=1" {
		t.Fatalf("Rücksprung nach Löschen: %q", loc)
	}
	if r := admin.post("/admin/keys/x/delete", url.Values{"return": {"https://evil.example/"}}); r.Header.Get("Location") != "/admin" {
		t.Fatalf("offene Weiterleitung: %q", r.Header.Get("Location"))
	}
	if left, _ := e.st.ListKeys(t.Context(), store.KeyFilter{UserSub: "u2", IncludeClosed: true}); len(left) != 2 {
		t.Fatalf("Ben hat noch %d Schlüssel, erwartet 2", len(left))
	}
	if p := admin.get("/admin/audit"); !strings.Contains(p, "Schlüssel gelöscht (Admin)") || !strings.Contains(p, "Zum Löschen") {
		t.Fatal("Löschen nicht im Protokoll")
	}

	// Abmelden leitet zu Keycloak und beendet die Sitzung.
	r = anna.post("/logout", nil)
	if loc := r.Header.Get("Location"); !strings.HasPrefix(loc, e.kc.issuer()+"/logout?") || !strings.Contains(loc, "id_token_hint") {
		t.Fatalf("Logout: %s %s", r.Status, loc)
	}
	if p := anna.get("/"); !strings.HasPrefix(p, "302") {
		t.Fatal("Sitzung nach Logout noch gültig")
	}
}

func TestCallbackRejectsWrongState(t *testing.T) {
	e := newEnv(t)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.Get(e.gw.URL + "/login")
	res, _ := c.Get(e.gw.URL + "/callback?code=x&state=falsch")
	if res.StatusCode != 400 {
		t.Fatalf("falscher State: %s", res.Status)
	}
}
