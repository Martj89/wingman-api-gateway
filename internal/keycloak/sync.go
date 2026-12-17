// Package keycloak periodically syncs users with active keys against Keycloak.
//
// If a user is deleted or disabled in Keycloak, or loses the access role, the
// sync blocks them here (their keys stop working). If they regain access, a
// block set by the sync is lifted again. Blocks set by an admin stay.
//
// Requirement: the OIDC client has a service account with the role
// realm-management/view-users; for client roles (resource_access.<client>.roles)
// also realm-management/view-clients.
//
// Realm roles and client roles are checked. If the roles come from another
// claim (e.g. groups), the sync only checks that the user still exists and is
// enabled.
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

// SyncActor marks blocks that were set by the sync.
const SyncActor = "keycloak-sync"

type Syncer struct {
	st        *store.Store
	log       *slog.Logger
	adminBase string
	role      string
	realm     bool     // check the role as a realm role
	clients   []string // check the role as a client role of these clients
	http      *http.Client

	mu        sync.Mutex
	clientIDs map[string]string // clientId -> internal ID
}

type Options struct {
	Issuer       string // …/realms/<realm>
	AdminURL     string // empty = …/admin/realms/<realm> derived from the issuer
	ClientID     string
	ClientSecret string
	Role         string   // access role; "*" = no role check
	RequireRole  bool     // check the role
	RolesClaims  []string // claims the login reads roles from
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

// Run syncs at the given interval until ctx is done.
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
		// Only check users with active keys or a block set by the sync.
		if u.ActiveKeys == 0 && !(u.Disabled() && u.DisabledBy == SyncActor) {
			continue
		}
		ok, reason, err := s.allowed(ctx, u.Sub)
		if err != nil {
			// An error never blocks anyone. The remaining users are still
			// checked; after several errors in a row Keycloak is probably
			// unreachable, so stop until the next run.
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

// maxFailedInRow limits requests to an obviously failing Keycloak.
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

// clientID returns the internal ID of a client (cached).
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
	// A missing client must not block anyone: treat it as an error.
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
