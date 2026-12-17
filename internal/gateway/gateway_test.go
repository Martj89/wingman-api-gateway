package gateway

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Martj89/wingman-api-gateway/internal/keys"
	"github.com/Martj89/wingman-api-gateway/internal/store"
)

func setup(t *testing.T, upstream http.HandlerFunc, token string) (*httptest.Server, *store.Store, string) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	st.UpsertUser(ctx, "u1", "anna@example.org", "Anna Müller")
	plain, hash, display := keys.New()
	if err := st.CreateKey(ctx, store.NewKey{ID: "k1", UserSub: "u1", Name: "opencode", Prefix: display, Hash: hash, CreatedBy: "u1"}, 10); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(up.URL)
	g := New(u, token, st, slog.New(slog.DiscardHandler))
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return srv, st, plain
}

func do(t *testing.T, method, u string, h map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, u, strings.NewReader(`{}`))
	for k, v := range h {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func TestIdentityIsSetAndSpoofingRemoved(t *testing.T) {
	var got http.Header
	var gotPath string
	srv, _, plain := setup(t, func(w http.ResponseWriter, r *http.Request) {
		got, gotPath = r.Header.Clone(), r.URL.Path
		w.Write([]byte(`{"ok":true}`))
	}, "")

	res, body := do(t, "POST", srv.URL+"/v1/chat/completions", map[string]string{
		"Authorization":            "Bearer " + plain,
		"X-Forwarded-User":         "boss@example.org",
		"X-Forwarded-Email":        "boss@example.org",
		"X-Forwarded-Groups":       "role:admin",
		"X-Forwarded-Access-Token": "fake",
		"X-Auth-Request-User":      "boss",
		"Cookie":                   "a=b",
		"X-Custom":                 "bleibt",
	})
	if res.StatusCode != 200 || !strings.Contains(body, "ok") {
		t.Fatalf("Status %d: %s", res.StatusCode, body)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("Pfad: %q", gotPath)
	}
	if got.Get("X-Forwarded-User") != "anna@example.org" || got.Get("X-Forwarded-Email") != "anna@example.org" {
		t.Errorf("Identität falsch: user=%q email=%q", got.Get("X-Forwarded-User"), got.Get("X-Forwarded-Email"))
	}
	for _, h := range []string{"Authorization", "X-Forwarded-Groups", "X-Forwarded-Access-Token", "X-Auth-Request-User", "Cookie"} {
		if got.Get(h) != "" {
			t.Errorf("%s wurde durchgereicht: %q", h, got.Get(h))
		}
	}
	if vs := got.Values("X-Forwarded-User"); len(vs) != 1 {
		t.Errorf("X-Forwarded-User mehrfach: %v", vs)
	}
	if got.Get("X-Custom") != "bleibt" {
		t.Error("normale Header sollen durchgehen")
	}
}

func TestUpstreamToken(t *testing.T) {
	var auth string
	srv, _, plain := setup(t, func(w http.ResponseWriter, r *http.Request) { auth = r.Header.Get("Authorization") }, "intern123")
	do(t, "GET", srv.URL+"/v1/models", map[string]string{"Authorization": "Bearer " + plain})
	if auth != "Bearer intern123" {
		t.Fatalf("Upstream-Token: %q", auth)
	}
}

func TestRejections(t *testing.T) {
	called := false
	srv, st, plain := setup(t, func(w http.ResponseWriter, r *http.Request) { called = true }, "")
	other, _, _ := keys.New()
	cases := map[string]map[string]string{
		"missing_api_key": {},
		"invalid_api_key": {"Authorization": "Bearer sk-irgendwas"},
	}
	cases["invalid_api_key "] = map[string]string{"Authorization": "Bearer " + other}
	for want, h := range cases {
		res, body := do(t, "GET", srv.URL+"/v1/models", h)
		if res.StatusCode != 401 || !strings.Contains(body, strings.TrimSpace(want)) {
			t.Errorf("%s: %d %s", want, res.StatusCode, body)
		}
	}
	st.SetUserDisabled(context.Background(), "u1", true, "admin", "")
	if res, body := do(t, "GET", srv.URL+"/v1/models", map[string]string{"Authorization": "Bearer " + plain}); res.StatusCode != 401 || !strings.Contains(body, "user_blocked") {
		t.Errorf("gesperrt: %d %s", res.StatusCode, body)
	}
	st.SetUserDisabled(context.Background(), "u1", false, "", "")
	st.RevokeKey(context.Background(), "k1", "", "admin")
	if res, body := do(t, "GET", srv.URL+"/v1/models", map[string]string{"Authorization": "Bearer " + plain}); res.StatusCode != 401 || !strings.Contains(body, "revoked_api_key") {
		t.Errorf("widerrufen: %d %s", res.StatusCode, body)
	}
	if called {
		t.Fatal("abgelehnte Anfrage hat die Plattform erreicht")
	}
}

func TestStreamingIsFlushed(t *testing.T) {
	srv, _, plain := setup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("data: 1\n\n"))
		w.(http.Flusher).Flush()
		time.Sleep(300 * time.Millisecond)
		w.Write([]byte("data: 2\n\n"))
	}, "")
	req, _ := http.NewRequest("POST", srv.URL+"/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer "+plain)
	start := time.Now()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	buf := make([]byte, 64)
	n, _ := res.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "data: 1") || time.Since(start) > 250*time.Millisecond {
		t.Fatalf("erstes Event nicht sofort: %q nach %v", buf[:n], time.Since(start))
	}
}

func TestLastUsedIsRecorded(t *testing.T) {
	srv, st, plain := setup(t, func(w http.ResponseWriter, r *http.Request) {}, "")
	do(t, "GET", srv.URL+"/v1/models", map[string]string{"Authorization": "Bearer " + plain})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if k, _ := st.GetKey(context.Background(), "k1"); k != nil && k.LastUsedAt != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("letzte Nutzung wurde nicht gespeichert")
}

// fakeAuth zählt TouchKey-Aufrufe.
type fakeAuth struct{ touches chan string }

func (f *fakeAuth) Authenticate(context.Context, []byte) (*store.KeyOwner, error) {
	return nil, store.ErrKeyInvalid
}
func (f *fakeAuth) TouchKey(_ context.Context, id string, _ time.Time) error {
	f.touches <- id
	return nil
}

func TestTouchedIsPruned(t *testing.T) {
	fa := &fakeAuth{touches: make(chan string, 1000)}
	u, _ := url.Parse("http://127.0.0.1:1")
	g := New(u, "", fa, slog.New(slog.DiscardHandler))
	now := time.Unix(1_000_000, 0)
	g.now = func() time.Time { return now }
	for i := range touchedPrune {
		g.touch(fmt.Sprint("alt", i))
	}
	now = now.Add(2 * touchEvery)
	g.touch("neu") // über der Grenze: alte Einträge fallen weg
	g.mu.Lock()
	n := len(g.touched)
	g.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d Einträge nach dem Aufräumen, erwartet 1", n)
	}
	// Innerhalb einer Minute wird nicht erneut geschrieben.
	g.touch("neu")
	for range touchedPrune + 1 {
		<-fa.touches
	}
	select {
	case id := <-fa.touches:
		t.Fatalf("zusätzlicher Schreibzugriff für %s", id)
	case <-time.After(50 * time.Millisecond):
	}
}

// Fehlt der Besitzer (darf nicht vorkommen), wird nicht ohne Identität weitergeleitet.
func TestNoOwnerIsNotForwarded(t *testing.T) {
	called := false
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	g := New(u, "", &fakeAuth{}, slog.New(slog.DiscardHandler))
	rec := httptest.NewRecorder()
	g.proxy.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/models", nil))
	if called || rec.Code != http.StatusBadGateway {
		t.Fatalf("weitergeleitet=%v Status=%d", called, rec.Code)
	}
}
