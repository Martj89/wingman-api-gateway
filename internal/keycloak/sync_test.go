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

	"github.com/Martj89/wingman-api-gateway/internal/keys"
	"github.com/Martj89/wingman-api-gateway/internal/store"
)

func TestSync(t *testing.T) {
	// Keycloak-Zustand: u1 ok, u2 deaktiviert, u3 ohne Rolle, u4 gelöscht, u5 von Admin gesperrt.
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
		if u != "u6" { // u6 hat keine Schlüssel und wird nicht geprüft
			_, hash, display := keys.New()
			st.CreateKey(ctx, store.NewKey{ID: keys.ID(), UserSub: u, Name: "k", Prefix: display, Hash: hash, CreatedBy: u}, 5)
		}
	}
	st.SetUserDisabled(ctx, "u5", true, "admin@example.org", "manuell")

	sy, err := New(Options{Issuer: kc.URL + "/realms/test", ClientID: "gateway", ClientSecret: "geheim", Role: "access_wingman", RequireRole: true, RolesClaims: []string{"realm_access.roles"}}, st, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := sy.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"u1": "", "u2": "in Keycloak deaktiviert", "u3": "Rolle access_wingman fehlt", "u4": "in Keycloak gelöscht", "u5": "manuell", "u6": ""}
	for sub, reason := range want {
		u, _ := st.GetUser(ctx, sub)
		if u.DisabledReason != reason || u.Disabled() != (reason != "") {
			t.Errorf("%s: gesperrt=%v Grund=%q, erwartet %q", sub, u.Disabled(), u.DisabledReason, reason)
		}
	}

	// u3 bekommt die Rolle zurück: Sperre des Abgleichs wird aufgehoben; Admin-Sperre von u5 bleibt.
	kcRoles["u3"] = append(kcRoles["u3"], "access_wingman")
	if err := sy.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if u, _ := st.GetUser(ctx, "u3"); u.Disabled() {
		t.Error("u3 wurde nicht entsperrt")
	}
	if u, _ := st.GetUser(ctx, "u5"); !u.Disabled() || u.DisabledBy != "admin@example.org" {
		t.Error("Admin-Sperre von u5 wurde aufgehoben")
	}
	if tokenCalls != 1 {
		t.Errorf("Service-Token sollte wiederverwendet werden, Abrufe: %d", tokenCalls)
	}

	// Keycloak-Fehler sperren niemanden.
	kc.Close()
	if err := sy.SyncOnce(ctx); err == nil {
		t.Error("Fehler wurde nicht gemeldet")
	}
	if u, _ := st.GetUser(ctx, "u1"); u.Disabled() {
		t.Error("u1 wurde wegen eines Keycloak-Fehlers gesperrt")
	}
}

func TestAdminBase(t *testing.T) {
	sy, err := New(Options{Issuer: "https://auth.example.com/realms/example"}, nil, nil)
	if err != nil || sy.adminBase != "https://auth.example.com/admin/realms/example" {
		t.Fatalf("%v %q", err, sy.adminBase)
	}
	if _, err := New(Options{Issuer: "https://example.org/issuer"}, nil, nil); err == nil {
		t.Fatal("Issuer ohne /realms/ akzeptiert")
	}
}

func TestSyncClientRolesAndGroups(t *testing.T) {
	// u1 hat die Rolle als Client-Rolle von "wingman", u2 nicht; u3 ist in Keycloak deaktiviert.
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
				t.Errorf("%s: Grund %q, erwartet %q", sub, u.DisabledReason, reason)
			}
		}
	}

	t.Run("Client-Rollen", func(t *testing.T) {
		st, sy := setup(t, "realm_access.roles", "resource_access.wingman.roles")
		if err := sy.SyncOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		check(t, st, map[string]string{"u1": "", "u2": "Rolle access_wingman fehlt", "u3": "in Keycloak deaktiviert"})
	})
	t.Run("unbekannter Client sperrt niemanden", func(t *testing.T) {
		st, sy := setup(t, "resource_access.gibtsnicht.roles")
		if err := sy.SyncOnce(context.Background()); err == nil {
			t.Error("Fehler erwartet")
		}
		check(t, st, map[string]string{"u1": "", "u2": ""})
	})
	t.Run("Gruppen: nur Existenz und Aktivierung", func(t *testing.T) {
		st, sy := setup(t, "groups")
		if err := sy.SyncOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		check(t, st, map[string]string{"u1": "", "u2": "", "u3": "in Keycloak deaktiviert"})
	})
}

// Ein Fehler bei einem Benutzer hält die Prüfung der anderen nicht auf; nach
// mehreren Fehlern in Folge wird abgebrochen.
func TestSyncContinuesAfterError(t *testing.T) {
	var userCalls int
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/realms/test/protocol/openid-connect/token":
			json.NewEncoder(w).Encode(map[string]any{"access_token": "svc", "token_type": "Bearer", "expires_in": 300})
		case strings.Contains(p, "/users/kaputt"), strings.Contains(p, "/users/weg"):
			userCalls++
			http.Error(w, "boom", 500)
		case strings.HasPrefix(p, "/admin/realms/test/users/"):
			userCalls++
			json.NewEncoder(w).Encode(map[string]any{"enabled": !strings.HasSuffix(p, "/aus")})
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
	add("kaputt", "aus")
	sy, _ := New(Options{Issuer: kc.URL + "/realms/test", ClientID: "c", ClientSecret: "s", Role: "r"}, st, slog.New(slog.DiscardHandler))
	if err := sy.SyncOnce(ctx); err == nil || !strings.Contains(err.Error(), "kaputt@") {
		t.Fatalf("Fehler nicht gemeldet: %v", err)
	}
	if u, _ := st.GetUser(ctx, "aus"); u.DisabledReason != "in Keycloak deaktiviert" {
		t.Fatal("Benutzer nach dem Fehler wurde nicht geprüft")
	}
	if u, _ := st.GetUser(ctx, "kaputt"); u.Disabled() {
		t.Fatal("Fehler hat zu einer Sperre geführt")
	}

	// Mehrere Fehler in Folge: Abbruch, die restlichen Benutzer werden nicht mehr abgefragt.
	add("weg1", "weg2", "weg3", "weg4", "weg5")
	userCalls = 0
	err = sy.SyncOnce(ctx)
	if err == nil || !strings.Contains(err.Error(), "abgebrochen") {
		t.Fatalf("kein Abbruch: %v", err)
	}
	if userCalls >= 6 {
		t.Fatalf("%d Abfragen trotz Abbruch", userCalls)
	}
}
