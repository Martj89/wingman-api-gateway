// Package config reads the configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Listen string

	// PublicURL is the public address of the UI (for redirects and cookies).
	PublicURL *url.URL

	// UpstreamURL is the internal address of the Wingman platform.
	UpstreamURL *url.URL
	// UpstreamToken, if set, is sent to the platform as a bearer token.
	UpstreamToken string

	// ChatURL is the optional address of Wingman Chat (link in the account menu).
	ChatURL string

	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	// OIDCScopes are requested at login; openid is always included.
	OIDCScopes []string
	// OIDCRolesClaims are claim paths holding roles or groups, e.g.
	// realm_access.roles, resource_access.<client>.roles or groups.
	OIDCRolesClaims []string
	OIDCEmailClaim  string
	OIDCNameClaim   string
	// OIDCRequireEmailVerified rejects logins whose email_verified is not true.
	OIDCRequireEmailVerified bool
	// OIDCUserinfo also reads the claims of the userinfo endpoint.
	OIDCUserinfo bool
	// OIDCLogoutURL overrides the end_session_endpoint from discovery;
	// "off" signs out locally only, not at the provider.
	OIDCLogoutURL string

	SessionSecret []byte
	SessionTTL    time.Duration

	// AccessRole allows own keys; "*" allows them for every signed-in user.
	AccessRole string
	AdminRole  string

	DBPath string

	MaxKeysPerUser int
	MaxKeyDays     int
	DefaultKeyDays int
	AllowNoExpiry  bool

	// Per-user limits of the gateway; 0 disables a limit.
	RateLimitPerMinute int
	MaxConcurrent      int
	MaxRequestMB       int

	// SyncInterval > 0 periodically syncs users with active keys against
	// Keycloak. Only possible with a Keycloak issuer (…/realms/<realm>).
	SyncInterval    time.Duration
	SyncRequireRole bool
	// KeycloakAdminURL is the realm's admin API; empty = derived from the issuer.
	KeycloakAdminURL string
}

func Load() (*Config, error) {
	var errs []error
	need := func(key string) string {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is missing", key))
		}
		return v
	}
	parseURL := func(key, def string) *url.URL {
		v := env(key, def)
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is missing", key))
			return nil
		}
		u, err := url.Parse(strings.TrimRight(v, "/"))
		if err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s is not a valid URL: %q", key, v))
			return nil
		}
		return u
	}

	c := &Config{
		Listen:                   env("LISTEN_ADDR", ":8080"),
		PublicURL:                parseURL("PUBLIC_URL", ""),
		UpstreamURL:              parseURL("UPSTREAM_URL", "http://platform:8080"),
		UpstreamToken:            os.Getenv("UPSTREAM_TOKEN"),
		ChatURL:                  strings.TrimRight(env("CHAT_URL", ""), "/"),
		OIDCIssuer:               strings.TrimRight(need("OIDC_ISSUER"), "/"),
		OIDCClientID:             need("OIDC_CLIENT_ID"),
		OIDCClientSecret:         need("OIDC_CLIENT_SECRET"),
		OIDCScopes:               listEnv("OIDC_SCOPES", "openid profile email"),
		OIDCRolesClaims:          listEnv("OIDC_ROLES_CLAIM", "realm_access.roles"),
		OIDCEmailClaim:           env("OIDC_EMAIL_CLAIM", "email"),
		OIDCNameClaim:            env("OIDC_NAME_CLAIM", "name"),
		OIDCLogoutURL:            env("OIDC_LOGOUT_URL", ""),
		KeycloakAdminURL:         strings.TrimRight(env("KEYCLOAK_ADMIN_URL", ""), "/"),
		OIDCUserinfo:             boolEnv("OIDC_USERINFO", false, &errs),
		OIDCRequireEmailVerified: boolEnv("OIDC_REQUIRE_EMAIL_VERIFIED", false, &errs),
		AccessRole:               env("ACCESS_ROLE", "access_wingman"),
		AdminRole:                env("ADMIN_ROLE", "wingman_api_admin"),
		DBPath:                   env("DB_PATH", "/data/gateway.db"),
		SyncRequireRole:          boolEnv("SYNC_REQUIRE_ROLE", true, &errs),
		AllowNoExpiry:            boolEnv("ALLOW_NO_EXPIRY", false, &errs),
		MaxKeysPerUser:           intEnv("MAX_KEYS_PER_USER", 10, &errs),
		MaxKeyDays:               intEnv("MAX_KEY_DAYS", 365, &errs),
		DefaultKeyDays:           intEnv("DEFAULT_KEY_DAYS", 90, &errs),
		SessionTTL:               durEnv("SESSION_TTL", 8*time.Hour, &errs),
		RateLimitPerMinute:       intEnv("RATE_LIMIT_PER_MINUTE", 300, &errs),
		MaxConcurrent:            intEnv("MAX_CONCURRENT_REQUESTS", 16, &errs),
		MaxRequestMB:             intEnv("MAX_REQUEST_MB", 50, &errs),
	}
	if c.ChatURL != "" {
		if u, err := url.Parse(c.ChatURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			errs = append(errs, fmt.Errorf("CHAT_URL is not a valid http(s) URL: %q", c.ChatURL))
		}
	}
	if !slices.Contains(c.OIDCScopes, "openid") {
		c.OIDCScopes = append([]string{"openid"}, c.OIDCScopes...)
	}
	if c.OIDCLogoutURL != "" && c.OIDCLogoutURL != "off" {
		if u, err := url.Parse(c.OIDCLogoutURL); err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("OIDC_LOGOUT_URL is neither a valid URL nor \"off\": %q", c.OIDCLogoutURL))
		}
	}

	// The sync uses the Keycloak admin API. On by default if the issuer
	// looks like Keycloak (…/realms/<realm>), otherwise off.
	keycloak := strings.Contains(c.OIDCIssuer, "/realms/")
	defSync := time.Duration(0)
	if keycloak {
		defSync = 10 * time.Minute
	}
	c.SyncInterval = durEnv("SYNC_INTERVAL", defSync, &errs)
	if c.SyncInterval > 0 && !keycloak {
		errs = append(errs, errors.New("SYNC_INTERVAL: the sync only works with Keycloak (issuer …/realms/<realm>); set SYNC_INTERVAL=0"))
	}

	secret := need("SESSION_SECRET")
	if secret != "" && len(secret) < 32 {
		errs = append(errs, errors.New("SESSION_SECRET must be at least 32 characters long"))
	}
	c.SessionSecret = []byte(secret)

	if c.MaxKeysPerUser < 1 {
		errs = append(errs, errors.New("MAX_KEYS_PER_USER must be at least 1"))
	}
	if c.MaxKeyDays < 1 {
		errs = append(errs, errors.New("MAX_KEY_DAYS must be at least 1"))
	}
	if c.DefaultKeyDays < 1 || c.DefaultKeyDays > c.MaxKeyDays {
		errs = append(errs, errors.New("DEFAULT_KEY_DAYS must be between 1 and MAX_KEY_DAYS"))
	}
	if c.AccessRole == "" || c.AdminRole == "" {
		errs = append(errs, errors.New("ACCESS_ROLE and ADMIN_ROLE must not be empty"))
	}
	if c.AdminRole == "*" {
		errs = append(errs, errors.New("ADMIN_ROLE must not be \"*\""))
	}
	if len(c.OIDCRolesClaims) == 0 && c.AccessRole != "*" {
		errs = append(errs, errors.New("OIDC_ROLES_CLAIM must not be empty"))
	}
	return c, errors.Join(errs...)
}

// SecureCookies is true when the UI is served over HTTPS.
func (c *Config) SecureCookies() bool { return c.PublicURL.Scheme == "https" }

// KeyDayOptions returns the selectable lifetimes in days; 0 means no expiry.
func (c *Config) KeyDayOptions() []int {
	var out []int
	for _, d := range []int{7, 30, 90, 180, 365} {
		if d <= c.MaxKeyDays {
			out = append(out, d)
		}
	}
	if len(out) == 0 || out[len(out)-1] != c.MaxKeyDays {
		out = append(out, c.MaxKeyDays)
	}
	if c.AllowNoExpiry {
		out = append(out, 0)
	}
	return out
}

// listEnv splits on spaces and commas.
func listEnv(key, def string) []string {
	return strings.FieldsFunc(env(key, def), func(r rune) bool { return r == ',' || r == ' ' })
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func intEnv(key string, def int, errs *[]error) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s is not a number: %q", key, v))
	}
	return n
}

func boolEnv(key string, def bool, errs *[]error) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s is not a boolean: %q", key, v))
	}
	return b
}

func durEnv(key string, def time.Duration, errs *[]error) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s is not a duration (e.g. 10m): %q", key, v))
	}
	return d
}
