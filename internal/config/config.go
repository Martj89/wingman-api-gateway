// Package config liest die Konfiguration aus Umgebungsvariablen.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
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

	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string

	SessionSecret []byte
	SessionTTL    time.Duration

	AccessRole string
	AdminRole  string

	DBPath string

	MaxKeysPerUser int
	MaxKeyDays     int
	DefaultKeyDays int
	AllowNoExpiry  bool

	// SyncInterval > 0 gleicht Benutzer mit aktiven Schlüsseln regelmäßig mit Keycloak ab.
	SyncInterval    time.Duration
	SyncRequireRole bool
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
		Listen:           env("LISTEN_ADDR", ":8080"),
		PublicURL:        parseURL("PUBLIC_URL", ""),
		UpstreamURL:      parseURL("UPSTREAM_URL", "http://platform:8080"),
		UpstreamToken:    os.Getenv("UPSTREAM_TOKEN"),
		OIDCIssuer:       strings.TrimRight(need("OIDC_ISSUER"), "/"),
		OIDCClientID:     need("OIDC_CLIENT_ID"),
		OIDCClientSecret: need("OIDC_CLIENT_SECRET"),
		AccessRole:       env("ACCESS_ROLE", "access_wingman"),
		AdminRole:        env("ADMIN_ROLE", "wingman_api_admin"),
		DBPath:           env("DB_PATH", "/data/gateway.db"),
		SyncRequireRole:  boolEnv("SYNC_REQUIRE_ROLE", true, &errs),
		AllowNoExpiry:    boolEnv("ALLOW_NO_EXPIRY", false, &errs),
		MaxKeysPerUser:   intEnv("MAX_KEYS_PER_USER", 10, &errs),
		MaxKeyDays:       intEnv("MAX_KEY_DAYS", 365, &errs),
		DefaultKeyDays:   intEnv("DEFAULT_KEY_DAYS", 90, &errs),
		SessionTTL:       durEnv("SESSION_TTL", 8*time.Hour, &errs),
		SyncInterval:     durEnv("SYNC_INTERVAL", 10*time.Minute, &errs),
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
