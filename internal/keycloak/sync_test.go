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

	sy, err := New(kc.URL+"/realms/test", "gateway", "geheim", "access_wingman", true, st, slog.New(slog.DiscardHandler))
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
	sy, err := New("https://auth.example.com/realms/example", "c", "s", "r", true, nil, nil)
	if err != nil || sy.adminBase != "https://auth.example.com/admin/realms/example" {
		t.Fatalf("%v %q", err, sy.adminBase)
	}
	if _, err := New("https://example.org/issuer", "c", "s", "r", true, nil, nil); err == nil {
		t.Fatal("Issuer ohne /realms/ akzeptiert")
	}
}
