// Package keycloak gleicht Benutzer mit aktiven Schlüsseln regelmäßig mit Keycloak ab.
//
// Wird ein Benutzer in Keycloak gelöscht, deaktiviert oder verliert er die
// Zugriffsrolle, sperrt der Abgleich ihn hier (seine Schlüssel funktionieren
// dann nicht mehr). Bekommt er den Zugriff zurück, wird eine vom Abgleich
// gesetzte Sperre wieder aufgehoben. Sperren durch einen Admin bleiben.
//
// Voraussetzung: Der OIDC-Client hat ein Service-Konto mit der Rolle
// realm-management/view-users; für Client-Rollen (resource_access.<client>.roles)
// zusätzlich realm-management/view-clients.
//
// Geprüft werden Realm-Rollen und Client-Rollen. Kommen die Rollen aus einem
// anderen Claim (z. B. groups), prüft der Abgleich nur, ob der Benutzer noch
// existiert und aktiv ist.
package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2/clientcredentials"

	"github.com/Martj89/wingman-api-gateway/internal/store"
)

// SyncActor kennzeichnet Sperren, die der Abgleich gesetzt hat.
const SyncActor = "keycloak-sync"

type Syncer struct {
	st        *store.Store
	log       *slog.Logger
	adminBase string
	role      string
	realm     bool     // Rolle als Realm-Rolle prüfen
	clients   []string // Rolle als Client-Rolle dieser Clients prüfen
	http      *http.Client

	mu        sync.Mutex
	clientIDs map[string]string // clientId -> interne ID
}

type Options struct {
	Issuer       string // …/realms/<realm>
	AdminURL     string // leer = …/admin/realms/<realm> aus dem Issuer
	ClientID     string
	ClientSecret string
	Role         string   // Zugriffsrolle; "*" = keine Rollenprüfung
	RequireRole  bool     // Rolle prüfen
	RolesClaims  []string // Claims, aus denen die Anmeldung die Rollen liest
}

var clientRolesClaim = regexp.MustCompile(`^resource_access\.([^.]+)\.roles$`)

func New(o Options, st *store.Store, log *slog.Logger) (*Syncer, error) {
	i := strings.Index(o.Issuer, "/realms/")
	if i < 0 {
		return nil, fmt.Errorf("Issuer %q enthält kein /realms/", o.Issuer)
	}
	cc := clientcredentials.Config{ClientID: o.ClientID, ClientSecret: o.ClientSecret, TokenURL: o.Issuer + "/protocol/openid-connect/token"}
	hc := cc.Client(context.Background())
	hc.Timeout = 15 * time.Second
	s := &Syncer{st: st, log: log, role: o.Role, http: hc, adminBase: o.AdminURL, clientIDs: map[string]string{}}
	if s.adminBase == "" {
		s.adminBase = o.Issuer[:i] + "/admin" + o.Issuer[i:]
	}
	if o.RequireRole && o.Role != "*" {
		var other []string
		for _, c := range o.RolesClaims {
			if c == "realm_access.roles" {
				s.realm = true
			} else if m := clientRolesClaim.FindStringSubmatch(c); m != nil {
				s.clients = append(s.clients, m[1])
			} else {
				other = append(other, c)
			}
		}
		if len(other) > 0 && log != nil {
			log.Warn("Keycloak-Abgleich prüft Rollen nur aus realm_access.roles und resource_access.<client>.roles", "ungeprüft", other)
		}
	}
	return s, nil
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
	var changed, failedInRow int
	var errs []error
	for _, u := range users {
		// Nur Benutzer mit aktiven Schlüsseln oder einer Sperre durch den Abgleich prüfen.
		if u.ActiveKeys == 0 && !(u.Disabled() && u.DisabledBy == SyncActor) {
			continue
		}
		ok, reason, err := s.allowed(ctx, u.Sub)
		if err != nil {
			// Ein Fehler sperrt niemanden. Die übrigen Benutzer werden trotzdem
			// geprüft; nach mehreren Fehlern in Folge ist Keycloak vermutlich
			// nicht erreichbar, dann bis zum nächsten Durchlauf aufhören.
			errs = append(errs, fmt.Errorf("%s: %w", u.Email, err))
			if failedInRow++; failedInRow >= maxFailedInRow {
				errs = append(errs, errors.New("abgebrochen nach mehreren Fehlern in Folge"))
				break
			}
			continue
		}
		failedInRow = 0
		switch {
		case !ok && !u.Disabled():
			if err := s.st.SetUserDisabled(ctx, u.Sub, true, SyncActor, reason); err != nil {
				return err
			}
			s.audit(ctx, "Benutzer gesperrt", u.Email, reason)
			s.log.Info("Benutzer gesperrt", "user", u.Email, "reason", reason)
			changed++
		case ok && u.Disabled() && u.DisabledBy == SyncActor:
			if err := s.st.SetUserDisabled(ctx, u.Sub, false, "", ""); err != nil {
				return err
			}
			s.audit(ctx, "Benutzer entsperrt", u.Email, "Zugriff in Keycloak wieder vorhanden")
			s.log.Info("Benutzer entsperrt", "user", u.Email)
			changed++
		}
	}
	s.log.Debug("Keycloak-Abgleich fertig", "changed", changed, "errors", len(errs))
	return errors.Join(errs...)
}

// maxFailedInRow begrenzt Anfragen an ein offensichtlich gestörtes Keycloak.
const maxFailedInRow = 3

func (s *Syncer) audit(ctx context.Context, action, user, detail string) {
	if err := s.st.Audit(ctx, SyncActor, action, user, "", detail); err != nil {
		s.log.Error("Protokolleintrag nicht gespeichert", "err", err, "action", action, "user", user, "detail", detail)
	}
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
	if !s.realm && len(s.clients) == 0 {
		return true, "", nil
	}
	type role struct {
		Name string `json:"name"`
	}
	has := func(path string) (bool, error) {
		var roles []role
		if err := s.get(ctx, path, &roles); err != nil {
			return false, err
		}
		return slices.ContainsFunc(roles, func(r role) bool { return r.Name == s.role }), nil
	}
	if s.realm {
		if ok, err := has("/users/" + url.PathEscape(sub) + "/role-mappings/realm/composite"); ok || err != nil {
			return ok, "", err
		}
	}
	for _, c := range s.clients {
		id, err := s.clientID(ctx, c)
		if err != nil {
			return false, "", err
		}
		if ok, err := has("/users/" + url.PathEscape(sub) + "/role-mappings/clients/" + url.PathEscape(id) + "/composite"); ok || err != nil {
			return ok, "", err
		}
	}
	return false, "Rolle " + s.role + " fehlt", nil
}

// clientID liefert die interne ID eines Clients (zwischengespeichert).
func (s *Syncer) clientID(ctx context.Context, clientID string) (string, error) {
	s.mu.Lock()
	id, ok := s.clientIDs[clientID]
	s.mu.Unlock()
	if ok {
		return id, nil
	}
	var list []struct {
		ID       string `json:"id"`
		ClientID string `json:"clientId"`
	}
	if err := s.get(ctx, "/clients?clientId="+url.QueryEscape(clientID), &list); err != nil {
		return "", err
	}
	for _, c := range list {
		if c.ClientID == clientID {
			s.mu.Lock()
			s.clientIDs[clientID] = c.ID
			s.mu.Unlock()
			return c.ID, nil
		}
	}
	// Ein fehlender Client darf niemanden sperren: als Fehler behandeln.
	return "", fmt.Errorf("Client %q in Keycloak nicht gefunden", clientID)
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
