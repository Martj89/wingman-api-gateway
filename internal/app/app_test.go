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

// fakeKeycloak is a minimal OIDC provider that checks PKCE.
type fakeKeycloak struct {
	srv    *httptest.Server
	signer jose.Signer
	pub    jose.JSONWebKey

	mu    sync.Mutex
	codes map[string]grant // code -> login
}

type grant struct {
	sub, email, name string
	roles            []string
	nonce, challenge string
	idExtra          map[string]any // extra claims in the ID token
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

// env is a complete setup: fake Keycloak, fake platform, gateway.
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

// browser is a signed-in user with its own cookie jar.
type browser struct {
	e    *env
	c    *http.Client
	csrf string
}

// login runs the OIDC flow and returns the redirect after the callback.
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
		t.Fatalf("PKCE/nonce missing: %s", auth)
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
		e.t.Fatalf("login of %s: %s", email, loc)
	}
	return b
}

// call sends an API request with the CSRF header and decodes the JSON response.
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
		b.e.t.Fatalf("create key: %d", st)
	}
	if !strings.HasPrefix(out.Secret, "wmk_") || out.Key.ID == "" || out.Key.Status != "active" {
		b.e.t.Fatalf("response: %+v", out)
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

	// Without a session: pages redirect to login, the API answers 401, /error is public.
	for _, p := range []string{"/", "/admin", "/audit"} {
		res, _ := anon.c.Get(e.gw.URL + p)
		if res.StatusCode != 302 || res.Header.Get("Location") != "/login" {
			t.Fatalf("%s without login: %d %s", p, res.StatusCode, res.Header.Get("Location"))
		}
	}
	if st := anon.call("GET", "/api/keys", nil, nil); st != 401 {
		t.Fatalf("API without login: %d", st)
	}
	if res, _ := anon.c.Get(e.gw.URL + "/error?reason=x"); res.StatusCode != 200 {
		t.Fatalf("/error: %d", res.StatusCode)
	}

	// Without a role: redirect to the error page with a code.
	if _, loc := e.login("u0", "nobody@example.org", "Niemand"); loc != "/error?reason=no_role" {
		t.Fatalf("without role: %s", loc)
	}

	anna := e.mustLogin("u1", "Anna@Example.org", "Anna", "access_wingman")
	var me map[string]any
	anna.call("GET", "/api/me", nil, &me)
	if me["chatUrl"] != "" {
		t.Fatalf("chatUrl without CHAT_URL: %v", me["chatUrl"])
	}
	if me["email"] != "anna@example.org" || me["canUse"] != true || me["isAdmin"] != false || me["maxKeys"] != float64(3) {
		t.Fatalf("/api/me: %v", me)
	}

	// Page and assets with a session, security headers set.
	res, _ := anna.c.Get(e.gw.URL + "/")
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "<title>App") {
		t.Fatalf("start page: %d", res.StatusCode)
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

	keyID, key := anna.createKey("Anna's test key")

	// The key works, identity = Anna (lower-cased), spoofed header removed.
	if code := e.api(key); code != 200 {
		t.Fatalf("API with key: %d", code)
	}
	if h := <-e.upstream; h.Get("X-Forwarded-User") != "anna@example.org" || len(h.Values("X-Forwarded-User")) != 1 {
		t.Fatalf("identity: %v", h.Values("X-Forwarded-User"))
	}

	// CSRF: rejected without token, with a wrong token, a foreign origin or without JSON.
	body1 := map[string]any{"name": "x", "days": 30}
	if st := anna.callWith("POST", "/api/keys", body1, nil, map[string]string{"Origin": e.gw.URL}); st != 403 {
		t.Fatalf("without CSRF: %d", st)
	}
	if st := anna.callWith("POST", "/api/keys", body1, nil, map[string]string{"X-CSRF-Token": "falsch"}); st != 403 {
		t.Fatalf("wrong CSRF: %d", st)
	}
	if st := anna.callWith("POST", "/api/keys", body1, nil, map[string]string{"X-CSRF-Token": anna.csrf, "Origin": "https://evil.example"}); st != 403 {
		t.Fatalf("foreign origin: %d", st)
	}
	req, _ := http.NewRequest("POST", e.gw.URL+"/api/keys", strings.NewReader("name=x&days=30"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-CSRF-Token", anna.csrf)
	if r, _ := anna.c.Do(req); r.StatusCode != 415 {
		t.Fatalf("form instead of JSON: %d", r.StatusCode)
	}

	// Invalid input.
	var ae apiErr
	if st := anna.call("POST", "/api/keys", map[string]any{"name": "x", "days": 9999}, &ae); st != 400 || !strings.Contains(ae.Error, "lifetime") {
		t.Fatalf("invalid lifetime: %d %v", st, ae)
	}
	if st := anna.call("POST", "/api/keys", map[string]any{"name": " ", "days": 30}, &ae); st != 400 {
		t.Fatalf("empty name: %d", st)
	}

	// Ben is not an admin and can neither see nor change Anna's key.
	ben := e.mustLogin("u2", "ben@example.org", "Ben", "access_wingman")
	if st := ben.call("GET", "/api/admin/keys", nil, nil); st != 403 {
		t.Fatalf("Ben admin API: %d", st)
	}
	if st := ben.call("POST", "/api/keys/"+keyID+"/revoke", nil, nil); st != 404 {
		t.Fatalf("Ben revokes Anna's key: %d", st)
	}
	if st := ben.call("DELETE", "/api/keys/"+keyID, nil, nil); st != 404 {
		t.Fatalf("Ben deletes Anna's key: %d", st)
	}
	if code := e.api(key); code != 200 {
		t.Fatalf("Anna's key after Ben's attempts: %d", code)
	}
	<-e.upstream
	if len(ben.keys("/api/keys")) != 0 {
		t.Fatal("Ben sees other users' keys")
	}

	// Per-user limit (3).
	ben.createKey("a")
	ben.createKey("b")
	ben.createKey("c")
	if st := ben.call("POST", "/api/keys", body1, &ae); st != 409 || !strings.Contains(ae.Error, "already have 3 active") {
		t.Fatalf("limit: %d %v", st, ae)
	}

	// Admin (without access_wingman) sees all keys, blocks and revokes.
	admin := e.mustLogin("u9", "admin@example.org", "Admin", "wingman_api_admin")
	all := admin.keys("/api/admin/keys")
	if len(all) != 4 {
		t.Fatalf("admin sees %d keys, want 4", len(all))
	}
	if found := admin.keys("/api/admin/keys?q=BEN@"); len(found) != 3 || found[0].UserEmail != "ben@example.org" {
		t.Fatalf("search: %+v", found)
	}
	if st := admin.call("POST", "/api/admin/users/u1/disable", map[string]string{"reason": "Test"}, nil); st != 200 {
		t.Fatalf("block: %d", st)
	}
	if code := e.api(key); code != 401 {
		t.Fatalf("blocked user: %d", code)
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
			t.Fatalf("user list: %+v", u)
		}
	}
	// Blocking also ended Anna's UI session.
	if st := anna.call("GET", "/api/keys", nil, nil); st != 401 {
		t.Fatalf("session of a blocked user: %d", st)
	}
	admin.call("POST", "/api/admin/users/u1/enable", nil, nil)
	anna = e.mustLogin("u1", "Anna@Example.org", "Anna", "access_wingman")
	if code := e.api(key); code != 200 {
		t.Fatalf("unblocked user: %d", code)
	}
	<-e.upstream
	if st := admin.call("POST", "/api/admin/users/u9/disable", nil, &ae); st != 400 || !strings.Contains(ae.Error, "cannot block yourself") {
		t.Fatalf("self-block: %d %v", st, ae)
	}
	if st := admin.call("POST", "/api/admin/keys/"+keyID+"/revoke", nil, nil); st != 204 {
		t.Fatalf("admin revoke: %d", st)
	}
	if code := e.api(key); code != 401 {
		t.Fatalf("revoked by admin: %d", code)
	}
	if st := admin.call("POST", "/api/admin/keys/"+keyID+"/revoke", nil, nil); st != 409 {
		t.Fatalf("double revoke: %d", st)
	}
	if k := anna.keys("/api/keys"); len(k) != 1 || k[0].Status != "revoked" {
		t.Fatalf("Anna does not see the revocation: %+v", k)
	}
	var ra struct {
		Revoked int `json:"revoked"`
	}
	if admin.call("POST", "/api/admin/users/u2/revoke-all", nil, &ra); ra.Revoked != 3 {
		t.Fatalf("revoke all: %d", ra.Revoked)
	}
	if active := admin.keys("/api/admin/keys"); len(active) != 0 {
		t.Fatalf("still %d active keys", len(active))
	}
	if closed := admin.keys("/api/admin/keys?all=1"); len(closed) != 4 {
		t.Fatalf("with all=1: %d", len(closed))
	}
	// An admin without access_wingman may not create own keys.
	if st := admin.call("POST", "/api/keys", body1, &ae); st != 403 {
		t.Fatalf("admin without access role: %d", st)
	}

	// Delete: an own active key is invalid and gone immediately.
	delID, delKey := anna.createKey("To delete")
	if st := anna.call("DELETE", "/api/keys/"+delID, nil, nil); st != 204 {
		t.Fatalf("delete: %d", st)
	}
	if code := e.api(delKey); code != 401 {
		t.Fatalf("deleted key: %d", code)
	}
	if k := anna.keys("/api/keys"); len(k) != 1 {
		t.Fatalf("still %d keys after delete", len(k))
	}
	// Admin deletes another user's revoked key.
	if st := admin.call("DELETE", "/api/admin/keys/"+keyID, nil, nil); st != 204 {
		t.Fatalf("admin delete: %d", st)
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
	for _, want := range []string{"Key created", "User blocked", "Key revoked (admin)", "Key deleted|To delete", "Key deleted (admin)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("audit log without %q:\n%s", want, joined)
		}
	}

	// Logout returns the Keycloak logout URL and ends the session.
	var lo struct {
		Redirect string `json:"redirect"`
	}
	if st := anna.call("POST", "/api/logout", nil, &lo); st != 200 || !strings.HasPrefix(lo.Redirect, e.kc.issuer()+"/logout?") || !strings.Contains(lo.Redirect, "id_token_hint") {
		t.Fatalf("logout: %d %s", st, lo.Redirect)
	}
	if st := anna.call("GET", "/api/me", nil, nil); st != 401 {
		t.Fatalf("session after logout: %d", st)
	}
}

func TestCallbackRejectsWrongState(t *testing.T) {
	e := newEnv(t)
	c := noRedirect()
	c.Get(e.gw.URL + "/login")
	res, _ := c.Get(e.gw.URL + "/callback?code=x&state=wrong")
	if res.StatusCode != 302 || res.Header.Get("Location") != "/error?reason=expired" {
		t.Fatalf("wrong state: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestOIDCConfig(t *testing.T) {
	me := func(b *browser) map[string]any {
		var m map[string]any
		b.call("GET", "/api/me", nil, &m)
		return m
	}

	t.Run("groups in ID token, custom claims", func(t *testing.T) {
		e := newEnv(t, func(c *config.Config) {
			c.OIDCScopes = []string{"openid", "groups", "mail"}
			c.OIDCRolesClaims = []string{"groups", "resource_access.gateway.roles"}
			c.OIDCEmailClaim, c.OIDCNameClaim = "upn", "display.name"
			c.AccessRole, c.AdminRole = "wingman-users", "wingman-admins"
		})
		// Realm roles no longer count here.
		if _, loc := e.loginWith(grant{sub: "x", email: "x@example.org", roles: []string{"wingman-users"}, idExtra: map[string]any{"upn": "x@example.org"}}); loc != "/error?reason=no_role" {
			t.Fatalf("realm role despite groups: %s", loc)
		}
		b, loc := e.loginWith(grant{sub: "g", email: "falsch@example.org", idExtra: map[string]any{
			"upn": "Grete@Example.org", "display": map[string]any{"name": "Grete G."}, "groups": []any{"wingman-users", "andere"},
		}})
		if loc != "/" {
			t.Fatalf("login with group: %s", loc)
		}
		if m := me(b); m["email"] != "grete@example.org" || m["name"] != "Grete G." || m["canUse"] != true || m["isAdmin"] != false {
			t.Fatalf("/api/me: %v", m)
		}
		// Client role via an object path, roles as a space-separated string.
		b, loc = e.loginWith(grant{sub: "a", idExtra: map[string]any{
			"upn": "admin@example.org", "resource_access": map[string]any{"gateway": map[string]any{"roles": "wingman-admins extra"}},
		}})
		if m := me(b); loc != "/" || m["isAdmin"] != true || m["canUse"] != false {
			t.Fatalf("admin via client role: %s %v", loc, m)
		}
		// Without the email claim there is no login.
		if _, loc := e.loginWith(grant{sub: "n", email: "n@example.org", idExtra: map[string]any{"groups": []any{"wingman-users"}}}); loc != "/error?reason=no_email" {
			t.Fatalf("without upn: %s", loc)
		}
	})

	t.Run("any signed-in user, verified email, no provider logout", func(t *testing.T) {
		e := newEnv(t, func(c *config.Config) {
			c.AccessRole = "*"
			c.OIDCRequireEmailVerified = true
			c.OIDCLogoutURL = "off"
		})
		if _, loc := e.loginWith(grant{sub: "u", email: "u@example.org", idExtra: map[string]any{"email_verified": false}}); loc != "/error?reason=email_unverified" {
			t.Fatalf("unverified: %s", loc)
		}
		b, loc := e.loginWith(grant{sub: "v", email: "v@example.org", idExtra: map[string]any{"email_verified": true}})
		if m := me(b); loc != "/" || m["canUse"] != true || m["isAdmin"] != false {
			t.Fatalf("no role with *: %s %v", loc, m)
		}
		b.createKey("works")
		var lo struct {
			Redirect string `json:"redirect"`
		}
		if b.call("POST", "/api/logout", nil, &lo); lo.Redirect != "/" {
			t.Fatalf("logout without provider: %q", lo.Redirect)
		}
	})

	t.Run("custom logout URL", func(t *testing.T) {
		e := newEnv(t, func(c *config.Config) { c.OIDCLogoutURL = "https://idp.example.org/logout" })
		b := e.mustLogin("u1", "a@example.org", "A", "access_wingman")
		var lo struct {
			Redirect string `json:"redirect"`
		}
		if b.call("POST", "/api/logout", nil, &lo); !strings.HasPrefix(lo.Redirect, "https://idp.example.org/logout?") {
			t.Fatalf("logout: %q", lo.Redirect)
		}
	})
}

// Keys without expiry are only possible with ALLOW_NO_EXPIRY and then work normally.
func TestNoExpiry(t *testing.T) {
	create := func(b *browser) (int, map[string]any) {
		var out map[string]any
		return b.call("POST", "/api/keys", map[string]any{"name": "paperless", "days": 0}, &out), out
	}
	dayOptions := func(b *browser) []any {
		var me map[string]any
		b.call("GET", "/api/me", nil, &me)
		return me["dayOptions"].([]any)
	}

	e := newEnv(t)
	anna := e.mustLogin("u1", "anna@example.org", "Anna", "access_wingman")
	if opts := dayOptions(anna); opts[len(opts)-1] == float64(0) {
		t.Fatalf("no expiry offered by default: %v", opts)
	}
	if st, out := create(anna); st != 400 {
		t.Fatalf("no expiry accepted by default: %d %v", st, out)
	}

	e = newEnv(t, func(c *config.Config) { c.AllowNoExpiry = true })
	anna = e.mustLogin("u1", "anna@example.org", "Anna", "access_wingman")
	if opts := dayOptions(anna); opts[len(opts)-1] != float64(0) {
		t.Fatalf("no expiry not offered: %v", opts)
	}
	st, out := create(anna)
	if st != 201 && st != 200 {
		t.Fatalf("create without expiry: %d %v", st, out)
	}
	key := out["key"].(map[string]any)
	if key["expiresAt"] != nil || key["status"] != "active" {
		t.Fatalf("key: %v", key)
	}
	if code := e.api(out["secret"].(string)); code != 200 {
		t.Fatalf("API with non-expiring key: %d", code)
	}
	<-e.upstream
}

// A blocked admin loses the admin API at once, also with a fresh login.
func TestBlockedAdmin(t *testing.T) {
	e := newEnv(t)
	a1 := e.mustLogin("a1", "one@example.org", "One", "access_wingman", "wingman_api_admin")
	a2 := e.mustLogin("a2", "two@example.org", "Two", "access_wingman", "wingman_api_admin")
	if st := a1.call("POST", "/api/admin/users/a2/disable", map[string]string{"reason": "test"}, nil); st != 200 {
		t.Fatalf("disable: %d", st)
	}
	if st := a2.call("GET", "/api/admin/users", nil, nil); st != 401 {
		t.Errorf("old session of the blocked admin: %d, want 401", st)
	}
	a2 = e.mustLogin("a2", "two@example.org", "Two", "access_wingman", "wingman_api_admin")
	var me struct {
		IsAdmin  bool `json:"isAdmin"`
		Disabled bool `json:"disabled"`
	}
	if st := a2.call("GET", "/api/me", nil, &me); st != 200 || me.IsAdmin || !me.Disabled {
		t.Errorf("/api/me: %d %+v", st, me)
	}
	if st := a2.call("GET", "/api/admin/users", nil, nil); st != 403 {
		t.Errorf("admin list while blocked: %d", st)
	}
	if st := a2.call("POST", "/api/admin/users/a2/enable", nil, nil); st != 403 {
		t.Errorf("self-unblock: %d", st)
	}
	if st := a1.call("POST", "/api/admin/users/a2/enable", nil, nil); st != 200 {
		t.Errorf("unblock by another admin: %d", st)
	}
	if st := a2.call("GET", "/api/admin/users", nil, nil); st != 200 {
		t.Errorf("admin list after unblock: %d", st)
	}
}

// Over HTTPS the cookies carry the __Host- prefix.
func TestHostCookiePrefix(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.PublicURL, _ = url.Parse("https://gateway.example.org") })
	res, err := noRedirect().Get(e.gw.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	c := res.Cookies()
	if len(c) != 1 || c[0].Name != "__Host-wag_login" || !c[0].Secure || c[0].Path != "/" || c[0].Domain != "" {
		t.Fatalf("cookies: %+v", c)
	}
}
