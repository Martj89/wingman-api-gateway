package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func base(t *testing.T) {
	t.Setenv("PUBLIC_URL", "https://keys.example.org")
	t.Setenv("OIDC_ISSUER", "https://auth.example.org/realms/r/")
	t.Setenv("OIDC_CLIENT_ID", "gw")
	t.Setenv("OIDC_CLIENT_SECRET", "geheim")
	t.Setenv("SESSION_SECRET", strings.Repeat("x", 32))
}

func TestDefaults(t *testing.T) {
	base(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDCIssuer != "https://auth.example.org/realms/r" || !slices.Equal(c.OIDCScopes, []string{"openid", "profile", "email"}) ||
		!slices.Equal(c.OIDCRolesClaims, []string{"realm_access.roles"}) || c.OIDCEmailClaim != "email" || c.OIDCNameClaim != "name" ||
		c.SyncInterval != 10*time.Minute || c.OIDCRequireEmailVerified || c.OIDCUserinfo || c.OIDCLogoutURL != "" {
		t.Fatalf("Standardwerte: %+v", c)
	}
}

func TestGenericProvider(t *testing.T) {
	base(t)
	t.Setenv("OIDC_ISSUER", "https://login.example.org/tenant/v2.0")
	t.Setenv("OIDC_SCOPES", "profile, email groups")
	t.Setenv("OIDC_ROLES_CLAIM", "groups,roles")
	t.Setenv("OIDC_EMAIL_CLAIM", "upn")
	t.Setenv("OIDC_REQUIRE_EMAIL_VERIFIED", "true")
	t.Setenv("OIDC_USERINFO", "1")
	t.Setenv("OIDC_LOGOUT_URL", "off")
	t.Setenv("ACCESS_ROLE", "*")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.OIDCScopes, []string{"openid", "profile", "email", "groups"}) || !slices.Equal(c.OIDCRolesClaims, []string{"groups", "roles"}) ||
		c.OIDCEmailClaim != "upn" || !c.OIDCRequireEmailVerified || !c.OIDCUserinfo || c.OIDCLogoutURL != "off" || c.AccessRole != "*" {
		t.Fatalf("%+v", c)
	}
	if c.SyncInterval != 0 {
		t.Fatalf("Abgleich ohne Keycloak an: %v", c.SyncInterval)
	}
}

func TestInvalid(t *testing.T) {
	for name, env := range map[string][2]string{
		"Admin-Platzhalter":      {"ADMIN_ROLE", "*"},
		"Abmelde-URL":            {"OIDC_LOGOUT_URL", "irgendwas"},
		"Wahrheitswert":          {"OIDC_USERINFO", "vielleicht"},
		"Abgleich ohne Keycloak": {"SYNC_INTERVAL", "5m"},
	} {
		t.Run(name, func(t *testing.T) {
			base(t)
			if name == "Abgleich ohne Keycloak" {
				t.Setenv("OIDC_ISSUER", "https://idp.example.org")
			}
			t.Setenv(env[0], env[1])
			if _, err := Load(); err == nil {
				t.Fatalf("%s=%s wurde akzeptiert", env[0], env[1])
			}
		})
	}
}
