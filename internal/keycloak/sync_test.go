package keycloak

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Martj89/wingman-api-gateway/internal/keys"
	"github.com/Martj89/wingman-api-gateway/internal/store"
)

func TestSync(t *testing.T) {
	// Keycloak state: u1 ok, u2 disabled, u3 without role, u4 deleted, u5 blocked by an admin.
	kcUsers := map[string]bool{"u1": true, "u2": false, "u3": true, "u5": true}
	kcRoles := map[string][]string{"u1": {"access_wingman", "default-roles"}, "u3": {"default-roles"}, "u5": {"access_wingman"}}
	tokenCalls := 0
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/realms/test/protocol/openid-connect/token" {
			tokenCalls++
			json.NewEncoder(w).Encode(map[string]any{"access_token": "svc", "token_type": "Bearer", "expires_in": 300})
			return
		}
		if r.Header.Get("Authorization") != "Bearer svc" {
			http.Error(w, "unauthorized", 401)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/admin/realms/test/users/")
		if !ok {
			http.NotFound(w, r)
			return
		}
		sub, roles := strings.CutSuffix(rest, "/role-mappings/realm/composite")
		enabled, exists := kcUsers[sub]
		switch {
		case !exists:
			http.NotFound(w, r)
		case roles:
			var out []map[string]string
			for _, n := range kcRoles[sub] {
				out = append(out, map[string]string{"name": n})
			}
			json.NewEncoder(w).Encode(out)
		default:
			json.NewEncoder(w).Encode(map[string]any{"id": sub, "enabled": enabled})
		}
	}))
	defer kc.Close()

	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, u := range []string{"u1", "u2", "u3", "u4", "u5", "u6"} {
		st.UpsertUser(ctx, u, u+"@example.org", u)
		if u != "u6" { // u6 has no keys and is not checked
			_, hash, display := keys.New()
			st.CreateKey(ctx, store.NewKey{ID: keys.ID(), UserSub: u, Name: "k", Prefix: display, Hash: hash, CreatedBy: u}, 5)
		}
	}
	st.SetUserDisabled(ctx, "u5", true, "admin@example.org", "manual")

	sy, err := New(Options{Issuer: kc.URL + "/realms/test", ClientID: "gateway", ClientSecret: "geheim", Role: "access_wingman", RequireRole: true, RolesClaims: []string{"realm_access.roles"}}, st, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := sy.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"u1": "", "u2": "disabled in Keycloak", "u3": "role access_wingman missing", "u4": "deleted in Keycloak", "u5": "manual", "u6": ""}
	for sub, reason := range want {
		u, _ := st.GetUser(ctx, sub)
		if u.DisabledReason != reason || u.Disabled() != (reason != "") {
			t.Errorf("%s: blocked=%v reason=%q, want %q", sub, u.Disabled(), u.DisabledReason, reason)
		}
	}

	// u3 gets the role back: the sync's block is lifted; u5's admin block stays.
	kcRoles["u3"] = append(kcRoles["u3"], "access_wingman")
	if err := sy.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if u, _ := st.GetUser(ctx, "u3"); u.Disabled() {
		t.Error("u3 was not unblocked")
	}
	if u, _ := st.GetUser(ctx, "u5"); !u.Disabled() || u.DisabledBy != "admin@example.org" {
		t.Error("u5's admin block was lifted")
	}
	if tokenCalls != 1 {
		t.Errorf("Service-Token sollte wiederverwendet werden, Abrufe: %d", tokenCalls)
	}

	// Keycloak errors block nobody.
	kc.Close()
	if err := sy.SyncOnce(ctx); err == nil {
		t.Error("error was not reported")
	}
	if u, _ := st.GetUser(ctx, "u1"); u.Disabled() {
		t.Error("u1 was blocked because of a Keycloak error")
	}
}

func TestAdminBase(t *testing.T) {
	sy, err := New(Options{Issuer: "https://auth.example.com/realms/example"}, nil, nil)
	if err != nil || sy.adminBase != "https://auth.example.com/admin/realms/example" {
		t.Fatalf("%v %q", err, sy.adminBase)
	}
	if _, err := New(Options{Issuer: "https://example.org/issuer"}, nil, nil); err == nil {
		t.Fatal("issuer without /realms/ accepted")
	}
}

func TestSyncClientRolesAndGroups(t *testing.T) {
	// u1 has the role as a client role of "wingman", u2 does not; u3 is disabled in Keycloak.
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/realms/test/protocol/openid-connect/token":
			json.NewEncoder(w).Encode(map[string]any{"access_token": "svc", "token_type": "Bearer", "expires_in": 300})
		case p == "/admin/realms/test/clients" && r.URL.Query().Get("clientId") == "wingman":
			json.NewEncoder(w).Encode([]map[string]string{{"id": "c-uuid", "clientId": "wingman"}})
		case p == "/admin/realms/test/clients":
			json.NewEncoder(w).Encode([]map[string]string{})
		case strings.HasSuffix(p, "/role-mappings/realm/composite"):
			json.NewEncoder(w).Encode([]map[string]string{{"name": "default-roles"}})
		case p == "/admin/realms/test/users/u1/role-mappings/clients/c-uuid/composite":
			json.NewEncoder(w).Encode([]map[string]string{{"name": "access_wingman"}})
		case strings.HasSuffix(p, "/role-mappings/clients/c-uuid/composite"):
			json.NewEncoder(w).Encode([]map[string]string{})
		case strings.HasPrefix(p, "/admin/realms/test/users/"):
			json.NewEncoder(w).Encode(map[string]any{"enabled": !strings.HasSuffix(p, "/u3")})
		default:
			http.NotFound(w, r)
		}
	}))
	defer kc.Close()

	setup := func(t *testing.T, claims ...string) (*store.Store, *Syncer) {
		ctx := context.Background()
		st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		for _, u := range []string{"u1", "u2", "u3"} {
			st.UpsertUser(ctx, u, u+"@example.org", u)
			_, hash, display := keys.New()
			st.CreateKey(ctx, store.NewKey{ID: keys.ID(), UserSub: u, Name: "k", Prefix: display, Hash: hash, CreatedBy: u}, 5)
		}
		sy, err := New(Options{Issuer: kc.URL + "/realms/test", ClientID: "gateway", ClientSecret: "geheim", Role: "access_wingman", RequireRole: true, RolesClaims: claims}, st, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		return st, sy
	}
	check := func(t *testing.T, st *store.Store, want map[string]string) {
		for sub, reason := range want {
			u, _ := st.GetUser(context.Background(), sub)
			if u.DisabledReason != reason {
				t.Errorf("%s: reason %q, want %q", sub, u.DisabledReason, reason)
			}
		}
	}

	t.Run("client roles", func(t *testing.T) {
		st, sy := setup(t, "realm_access.roles", "resource_access.wingman.roles")
		if err := sy.SyncOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		check(t, st, map[string]string{"u1": "", "u2": "role access_wingman missing", "u3": "disabled in Keycloak"})
	})
	t.Run("unknown client blocks nobody", func(t *testing.T) {
		st, sy := setup(t, "resource_access.gibtsnicht.roles")
		if err := sy.SyncOnce(context.Background()); err == nil {
			t.Error("error expected")
		}
		check(t, st, map[string]string{"u1": "", "u2": ""})
	})
	t.Run("groups: only existence and enabled state", func(t *testing.T) {
		st, sy := setup(t, "groups")
		if err := sy.SyncOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		check(t, st, map[string]string{"u1": "", "u2": "", "u3": "disabled in Keycloak"})
	})
}

// An error for one user does not stop the others from being checked; after
// several errors in a row the run is aborted.
func TestSyncContinuesAfterError(t *testing.T) {
	var userCalls int
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/realms/test/protocol/openid-connect/token":
			json.NewEncoder(w).Encode(map[string]any{"access_token": "svc", "token_type": "Bearer", "expires_in": 300})
		case strings.Contains(p, "/users/broken"), strings.Contains(p, "/users/gone"):
			userCalls++
			http.Error(w, "boom", 500)
		case strings.HasPrefix(p, "/admin/realms/test/users/"):
			userCalls++
			json.NewEncoder(w).Encode(map[string]any{"enabled": !strings.HasSuffix(p, "/off")})
		}
	}))
	defer kc.Close()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	add := func(subs ...string) {
		for _, u := range subs {
			st.UpsertUser(ctx, u, u+"@example.org", u)
			_, hash, display := keys.New()
			st.CreateKey(ctx, store.NewKey{ID: keys.ID(), UserSub: u, Name: "k", Prefix: display, Hash: hash, CreatedBy: u}, 5)
		}
	}
	add("broken", "off")
	sy, _ := New(Options{Issuer: kc.URL + "/realms/test", ClientID: "c", ClientSecret: "s", Role: "r"}, st, slog.New(slog.DiscardHandler))
	if err := sy.SyncOnce(ctx); err == nil || !strings.Contains(err.Error(), "broken@") {
		t.Fatalf("error not reported: %v", err)
	}
	if u, _ := st.GetUser(ctx, "off"); u.DisabledReason != "disabled in Keycloak" {
		t.Fatal("user after the error was not checked")
	}
	if u, _ := st.GetUser(ctx, "broken"); u.Disabled() {
		t.Fatal("an error led to a block")
	}

	// Several errors in a row: abort, the remaining users are no longer queried.
	add("gone1", "gone2", "gone3", "gone4", "gone5")
	userCalls = 0
	err = sy.SyncOnce(ctx)
	if err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Fatalf("no abort: %v", err)
	}
	if userCalls >= 6 {
		t.Fatalf("%d requests despite abort", userCalls)
	}
}

func TestSyncEndsAdminSessions(t *testing.T) {
	// a1 keeps the admin role, a2 lost it, a3 is disabled, a4 was deleted.
	kcUsers := map[string]bool{"a1": true, "a2": true, "a3": false}
	kcRoles := map[string][]string{"a1": {"wingman_api_admin"}, "a2": {"access_wingman"}, "a3": {"wingman_api_admin"}}
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/realms/test/protocol/openid-connect/token" {
			json.NewEncoder(w).Encode(map[string]any{"access_token": "svc", "token_type": "Bearer", "expires_in": 300})
			return
		}
		rest, _ := strings.CutPrefix(r.URL.Path, "/admin/realms/test/users/")
		sub, roles := strings.CutSuffix(rest, "/role-mappings/realm/composite")
		enabled, exists := kcUsers[sub]
		switch {
		case !exists:
			http.NotFound(w, r)
		case roles:
			var out []map[string]string
			for _, n := range kcRoles[sub] {
				out = append(out, map[string]string{"name": n})
			}
			json.NewEncoder(w).Encode(out)
		default:
			json.NewEncoder(w).Encode(map[string]any{"id": sub, "enabled": enabled})
		}
	}))
	defer kc.Close()

	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, u := range []string{"a1", "a2", "a3", "a4"} {
		st.UpsertUser(ctx, u, u+"@example.org", u)
		err := st.CreateSession(ctx, keys.Hash("s-"+u), store.Session{Sub: u, Email: u + "@example.org", IsAdmin: true, CSRF: "c", ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
	}
	sy, err := New(Options{Issuer: kc.URL + "/realms/test", ClientID: "gateway", ClientSecret: "geheim", Role: "access_wingman",
		AdminRole: "wingman_api_admin", RequireRole: true, RolesClaims: []string{"realm_access.roles"}}, st, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := sy.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	for u, alive := range map[string]bool{"a1": true, "a2": false, "a3": false, "a4": false} {
		_, err := st.GetSession(ctx, keys.Hash("s-"+u))
		if (err == nil) != alive {
			t.Errorf("%s: session alive=%v, want %v", u, err == nil, alive)
		}
	}
	entries, _ := st.ListAudit(ctx, 10)
	if len(entries) != 3 || entries[0].Action != "Admin sessions ended" {
		t.Errorf("audit: %+v", entries)
	}

	// A Keycloak outage never ends a session.
	st.CreateSession(ctx, keys.Hash("s-a2"), store.Session{Sub: "a2", Email: "a2@example.org", IsAdmin: true, CSRF: "c", ExpiresAt: time.Now().Add(time.Hour)})
	kc.Close()
	if err := sy.SyncOnce(ctx); err == nil {
		t.Error("error was not reported")
	}
	if _, err := st.GetSession(ctx, keys.Hash("s-a2")); err != nil {
		t.Error("session was ended because of a Keycloak error")
	}
}
