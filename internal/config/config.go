// Package config liest die Konfiguration aus Umgebungsvariablen.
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

	// PublicURL ist die öffentliche Adresse der Oberfläche (für Redirects und Cookies).
	PublicURL *url.URL

	// UpstreamURL ist die interne Adresse der Wingman-Plattform.
	UpstreamURL *url.URL
	// UpstreamToken wird, falls gesetzt, als Bearer-Token an die Plattform gesendet.
	UpstreamToken string

	// ChatURL ist optional die Adresse von Wingman Chat (Link im Kontomenü).
	ChatURL string

	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	// OIDCScopes werden beim Login angefragt; openid ist immer dabei.
	OIDCScopes []string
	// OIDCRolesClaims sind Claim-Pfade mit Rollen oder Gruppen, z. B.
	// realm_access.roles, resource_access.<client>.roles oder groups.
	OIDCRolesClaims []string
	OIDCEmailClaim  string
	OIDCNameClaim   string
	// OIDCRequireEmailVerified lehnt Anmeldungen ab, deren email_verified nicht true ist.
	OIDCRequireEmailVerified bool
	// OIDCUserinfo liest zusätzlich die Claims des Userinfo-Endpunkts.
	OIDCUserinfo bool
	// OIDCLogoutURL ersetzt den end_session_endpoint aus der Discovery;
	// "off" meldet nur hier ab, nicht beim Anbieter.
	OIDCLogoutURL string

	SessionSecret []byte
	SessionTTL    time.Duration

	// AccessRole erlaubt eigene Schlüssel; "*" erlaubt es jedem angemeldeten Benutzer.
	AccessRole string
	AdminRole  string

	DBPath string

	MaxKeysPerUser int
	MaxKeyDays     int
	DefaultKeyDays int
	AllowNoExpiry  bool

	// SyncInterval > 0 gleicht Benutzer mit aktiven Schlüsseln regelmäßig mit
	// Keycloak ab. Nur bei einem Keycloak-Issuer (…/realms/<realm>) möglich.
	SyncInterval    time.Duration
	SyncRequireRole bool
	// KeycloakAdminURL ist die Admin-API des Realms; leer = aus dem Issuer abgeleitet.
	KeycloakAdminURL string
}

func Load() (*Config, error) {
	var errs []error
	need := func(key string) string {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			errs = append(errs, fmt.Errorf("%s fehlt", key))
		}
		return v
	}
	parseURL := func(key, def string) *url.URL {
		v := env(key, def)
		if v == "" {
			errs = append(errs, fmt.Errorf("%s fehlt", key))
			return nil
		}
		u, err := url.Parse(strings.TrimRight(v, "/"))
		if err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s ist keine gültige URL: %q", key, v))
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
	}
	if c.ChatURL != "" {
		if u, err := url.Parse(c.ChatURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			errs = append(errs, fmt.Errorf("CHAT_URL ist keine gültige http(s)-URL: %q", c.ChatURL))
		}
	}
	if !slices.Contains(c.OIDCScopes, "openid") {
		c.OIDCScopes = append([]string{"openid"}, c.OIDCScopes...)
	}
	if c.OIDCLogoutURL != "" && c.OIDCLogoutURL != "off" {
		if u, err := url.Parse(c.OIDCLogoutURL); err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("OIDC_LOGOUT_URL ist keine gültige URL und nicht \"off\": %q", c.OIDCLogoutURL))
		}
	}

	// Der Abgleich nutzt die Keycloak-Admin-API. Standardmäßig an, wenn der
	// Issuer nach Keycloak aussieht (…/realms/<realm>), sonst aus.
	keycloak := strings.Contains(c.OIDCIssuer, "/realms/")
	defSync := time.Duration(0)
	if keycloak {
		defSync = 10 * time.Minute
	}
	c.SyncInterval = durEnv("SYNC_INTERVAL", defSync, &errs)
	if c.SyncInterval > 0 && !keycloak {
		errs = append(errs, errors.New("SYNC_INTERVAL: der Abgleich geht nur mit Keycloak (Issuer …/realms/<realm>); SYNC_INTERVAL=0 setzen"))
	}

	secret := need("SESSION_SECRET")
	if secret != "" && len(secret) < 32 {
		errs = append(errs, errors.New("SESSION_SECRET muss mindestens 32 Zeichen lang sein"))
	}
	c.SessionSecret = []byte(secret)

	if c.MaxKeysPerUser < 1 {
		errs = append(errs, errors.New("MAX_KEYS_PER_USER muss mindestens 1 sein"))
	}
	if c.MaxKeyDays < 1 {
		errs = append(errs, errors.New("MAX_KEY_DAYS muss mindestens 1 sein"))
	}
	if c.DefaultKeyDays < 1 || c.DefaultKeyDays > c.MaxKeyDays {
		errs = append(errs, errors.New("DEFAULT_KEY_DAYS muss zwischen 1 und MAX_KEY_DAYS liegen"))
	}
	if c.AccessRole == "" || c.AdminRole == "" {
		errs = append(errs, errors.New("ACCESS_ROLE und ADMIN_ROLE dürfen nicht leer sein"))
	}
	if c.AdminRole == "*" {
		errs = append(errs, errors.New("ADMIN_ROLE darf nicht \"*\" sein"))
	}
	if len(c.OIDCRolesClaims) == 0 && c.AccessRole != "*" {
		errs = append(errs, errors.New("OIDC_ROLES_CLAIM darf nicht leer sein"))
	}
	return c, errors.Join(errs...)
}

// SecureCookies ist wahr, wenn die Oberfläche über HTTPS ausgeliefert wird.
func (c *Config) SecureCookies() bool { return c.PublicURL.Scheme == "https" }

// KeyDayOptions liefert die auswählbaren Laufzeiten in Tagen; 0 bedeutet unbegrenzt.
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

// listEnv trennt an Leerzeichen und Kommas.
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
		*errs = append(*errs, fmt.Errorf("%s ist keine Zahl: %q", key, v))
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
		*errs = append(*errs, fmt.Errorf("%s ist kein Wahrheitswert: %q", key, v))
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
		*errs = append(*errs, fmt.Errorf("%s ist keine Dauer (z. B. 10m): %q", key, v))
	}
	return d
}
