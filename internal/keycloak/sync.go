// Package keycloak gleicht Benutzer mit aktiven Schlüsseln regelmäßig mit Keycloak ab.
//
// Wird ein Benutzer in Keycloak gelöscht, deaktiviert oder verliert er die
// Zugriffsrolle, sperrt der Abgleich ihn hier (seine Schlüssel funktionieren
// dann nicht mehr). Bekommt er den Zugriff zurück, wird eine vom Abgleich
// gesetzte Sperre wieder aufgehoben. Sperren durch einen Admin bleiben.
//
// Voraussetzung: Der OIDC-Client hat ein Service-Konto mit der Rolle
// realm-management/view-users.
package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2/clientcredentials"

	"github.com/Martj89/wingman-api-gateway/internal/store"
)

// SyncActor kennzeichnet Sperren, die der Abgleich gesetzt hat.
const SyncActor = "keycloak-sync"

type Syncer struct {
	st          *store.Store
	log         *slog.Logger
	adminBase   string
	role        string
	requireRole bool
	http        *http.Client
}

// New leitet aus dem Issuer (…/realms/<realm>) die Admin-API (…/admin/realms/<realm>) ab.
func New(issuer, clientID, clientSecret, role string, requireRole bool, st *store.Store, log *slog.Logger) (*Syncer, error) {
	i := strings.Index(issuer, "/realms/")
	if i < 0 {
		return nil, fmt.Errorf("Issuer %q enthält kein /realms/", issuer)
	}
	cc := clientcredentials.Config{ClientID: clientID, ClientSecret: clientSecret, TokenURL: issuer + "/protocol/openid-connect/token"}
	hc := cc.Client(context.Background())
	hc.Timeout = 15 * time.Second
	return &Syncer{
		st: st, log: log, role: role, requireRole: requireRole, http: hc,
		adminBase: issuer[:i] + "/admin" + issuer[i:],
	}, nil
}

// Run gleicht im angegebenen Abstand ab, bis ctx endet.
func (s *Syncer) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.SyncOnce(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("Keycloak-Abgleich fehlgeschlagen", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Syncer) SyncOnce(ctx context.Context) error {
	users, err := s.st.ListUsers(ctx)
	if err != nil {
		return err
	}
	var changed int
	for _, u := range users {
		// Nur Benutzer mit aktiven Schlüsseln oder einer Sperre durch den Abgleich prüfen.
		if u.ActiveKeys == 0 && !(u.Disabled() && u.DisabledBy == SyncActor) {
			continue
		}
		ok, reason, err := s.allowed(ctx, u.Sub)
		if err != nil {
			return fmt.Errorf("%s: %w", u.Email, err)
		}
		switch {
		case !ok && !u.Disabled():
			if err := s.st.SetUserDisabled(ctx, u.Sub, true, SyncActor, reason); err != nil {
				return err
			}
			s.st.Audit(ctx, SyncActor, "Benutzer gesperrt", u.Email, "", reason)
			s.log.Info("Benutzer gesperrt", "user", u.Email, "reason", reason)
			changed++
		case ok && u.Disabled() && u.DisabledBy == SyncActor:
			if err := s.st.SetUserDisabled(ctx, u.Sub, false, "", ""); err != nil {
				return err
			}
			s.st.Audit(ctx, SyncActor, "Benutzer entsperrt", u.Email, "", "Zugriff in Keycloak wieder vorhanden")
			s.log.Info("Benutzer entsperrt", "user", u.Email)
			changed++
		}
	}
	s.log.Debug("Keycloak-Abgleich fertig", "changed", changed)
	return nil
}

func (s *Syncer) allowed(ctx context.Context, sub string) (bool, string, error) {
	var user struct {
		Enabled bool `json:"enabled"`
	}
	switch err := s.get(ctx, "/users/"+url.PathEscape(sub), &user); {
	case errors.Is(err, errNotFound):
		return false, "in Keycloak gelöscht", nil
	case err != nil:
		return false, "", err
	case !user.Enabled:
		return false, "in Keycloak deaktiviert", nil
	}
	if !s.requireRole {
		return true, "", nil
	}
	var roles []struct {
		Name string `json:"name"`
	}
	if err := s.get(ctx, "/users/"+url.PathEscape(sub)+"/role-mappings/realm/composite", &roles); err != nil {
		return false, "", err
	}
	for _, r := range roles {
		if r.Name == s.role {
			return true, "", nil
		}
	}
	return false, "Rolle " + s.role + " fehlt", nil
}

var errNotFound = errors.New("not found")

func (s *Syncer) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.adminBase+path, nil)
	if err != nil {
		return err
	}
	res, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotFound:
		return errNotFound
	case res.StatusCode != http.StatusOK:
		return fmt.Errorf("Keycloak %s: HTTP %d", path, res.StatusCode)
	}
	return json.NewDecoder(res.Body).Decode(v)
}
