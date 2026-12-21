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
// It also checks every user with a live admin session in the UI: if the user
// is gone, disabled or has lost the admin role, their sessions are ended, so
// the admin rights from the login do not outlive the role.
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
	adminRole string
	checkRole bool     // check the access role (not only "exists and enabled")
	realm     bool     // roles are realm roles
	clients   []string // roles are client roles of these clients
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
	AdminRole    string   // admin role, checked for users with live admin sessions
	RequireRole  bool     // check the access role
	RolesClaims  []string // claims the login reads roles from
}

var clientRolesClaim = regexp.MustCompile(`^resource_access\.([^.]+)\.roles$`)

func New(o Options, st *store.Store, log *slog.Logger) (*Syncer, error) {
	i := strings.Index(o.Issuer, "/realms/")
	if i < 0 {
		return nil, fmt.Errorf("issuer %q does not contain /realms/", o.Issuer)
	}
	cc := clientcredentials.Config{ClientID: o.ClientID, ClientSecret: o.ClientSecret, TokenURL: o.Issuer + "/protocol/openid-connect/token"}
	hc := cc.Client(context.Background())
	hc.Timeout = 15 * time.Second
	s := &Syncer{st: st, log: log, role: o.Role, adminRole: o.AdminRole, checkRole: o.RequireRole && o.Role != "*",
		http: hc, adminBase: o.AdminURL, clientIDs: map[string]string{}}
	if s.adminBase == "" {
		s.adminBase = o.Issuer[:i] + "/admin" + o.Issuer[i:]
	}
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
		log.Warn("Keycloak sync only checks roles from realm_access.roles and resource_access.<client>.roles", "unchecked", other)
	}
	return s, nil
}

// Run syncs at the given interval until ctx is done.
func (s *Syncer) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.SyncOnce(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("Keycloak sync failed", "err", err)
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
				errs = append(errs, errors.New("aborted after several errors in a row"))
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
			s.audit(ctx, "User blocked", u.Email, reason)
			s.log.Info("user blocked", "user", u.Email, "reason", reason)
			changed++
		case ok && u.Disabled() && u.DisabledBy == SyncActor:
			if err := s.st.SetUserDisabled(ctx, u.Sub, false, "", ""); err != nil {
				return err
			}
			s.audit(ctx, "User unblocked", u.Email, "access restored in Keycloak")
			s.log.Info("user unblocked", "user", u.Email)
			changed++
		}
	}
	if failedInRow < maxFailedInRow {
		n, err := s.syncAdminSessions(ctx)
		if err != nil {
			errs = append(errs, err)
		}
		changed += n
	}
	s.log.Debug("Keycloak sync done", "changed", changed, "errors", len(errs))
	return errors.Join(errs...)
}

// syncAdminSessions ends the sessions of users with live admin sessions who
// are gone, disabled or no longer have the admin role. They can sign in again
// and get the rights they have now.
func (s *Syncer) syncAdminSessions(ctx context.Context) (int, error) {
	admins, err := s.st.AdminSessions(ctx)
	if err != nil {
		return 0, err
	}
	var changed, failedInRow int
	var errs []error
	for _, a := range admins {
		ok, reason, err := s.hasRole(ctx, a.Sub, s.adminRole, true)
		if err != nil {
			// As above: an error never ends a session.
			errs = append(errs, fmt.Errorf("%s: %w", a.Email, err))
			if failedInRow++; failedInRow >= maxFailedInRow {
				errs = append(errs, errors.New("admin check aborted after several errors in a row"))
				break
			}
			continue
		}
		failedInRow = 0
		if ok {
			continue
		}
		n, err := s.st.DeleteUserSessions(ctx, a.Sub)
		if err != nil {
			return changed, err
		}
		if n > 0 {
			s.audit(ctx, "Admin sessions ended", a.Email, reason)
			s.log.Info("admin sessions ended", "user", a.Email, "reason", reason, "sessions", n)
			changed++
		}
	}
	return changed, errors.Join(errs...)
}

// maxFailedInRow limits requests to an obviously failing Keycloak.
const maxFailedInRow = 3

func (s *Syncer) audit(ctx context.Context, action, user, detail string) {
	if err := s.st.Audit(ctx, SyncActor, action, user, "", detail); err != nil {
		s.log.Error("could not write audit entry", "err", err, "action", action, "user", user, "detail", detail)
	}
}

func (s *Syncer) allowed(ctx context.Context, sub string) (bool, string, error) {
	return s.hasRole(ctx, sub, s.role, s.checkRole)
}

// hasRole checks that the user exists and is enabled and, if checkRole is set
// and roles come from realm or client roles, that they have the role.
func (s *Syncer) hasRole(ctx context.Context, sub, roleName string, checkRole bool) (bool, string, error) {
	var user struct {
		Enabled bool `json:"enabled"`
	}
	switch err := s.get(ctx, "/users/"+url.PathEscape(sub), &user); {
	case errors.Is(err, errNotFound):
		return false, "deleted in Keycloak", nil
	case err != nil:
		return false, "", err
	case !user.Enabled:
		return false, "disabled in Keycloak", nil
	}
	if !checkRole || (!s.realm && len(s.clients) == 0) {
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
		return slices.ContainsFunc(roles, func(r role) bool { return r.Name == roleName }), nil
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
	return false, "role " + roleName + " missing", nil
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
	return "", fmt.Errorf("client %q not found in Keycloak", clientID)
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
