# wingman-api-gateway

Persönliche API-Schlüssel für die [Wingman-Plattform](https://github.com/adrianliechti/wingman).

- **Benutzer** melden sich über Keycloak an und erstellen, sehen und widerrufen ihre eigenen Schlüssel, z. B. für opencode.
- **Admins** sehen alle Schlüssel aller Benutzer, widerrufen sie, sperren Benutzer und sehen ein Protokoll.
- **Gateway:** Anfragen an `/v1/*` mit gültigem Schlüssel werden an die Plattform weitergeleitet, mit der E-Mail des Besitzers als `X-Forwarded-User`. Dadurch ordnet **Wingman Insights** Kosten und Nutzung jedem einzelnen Benutzer zu.

```
opencode ──Bearer wmk_…──▶ wingman-api-gateway ──X-Forwarded-User: anna@…──▶ Wingman-Plattform ──▶ Hetzner
                               │                                                   │
                       Keycloak-Login (UI)                                   Telemetrie ──▶ Insights
```

## Sicherheit

- Schlüssel: `wmk_` + 256 Bit Zufall. Gespeichert wird nur der SHA-256-Hash. Der Klartext wird genau einmal angezeigt.
- Alle vom Client mitgeschickten Identitäts-Header (`X-Forwarded-*`, `X-Auth-Request-*`, `Authorization`, `Cookie` …) werden entfernt, bevor die Anfrage zur Plattform geht.
- Login per OIDC Authorization Code mit PKCE (S256), State und Nonce. Rollen kommen aus dem signierten Access-Token.
- Sitzungen liegen serverseitig. Das Cookie ist `HttpOnly`, `Secure` und `SameSite=Lax`. Formulare sind per CSRF-Token und Origin-Prüfung geschützt.
- Strenge CSP ohne Inline-Skripte, `frame-ancestors 'none'`.
- **Keycloak-Abgleich** (alle 10 Minuten): Wird ein Benutzer in Keycloak gelöscht, deaktiviert oder verliert er die Rolle, werden seine Schlüssel gesperrt. Bekommt er den Zugriff zurück, wird diese Sperre aufgehoben. Sperren durch einen Admin bleiben bestehen.

> Die Plattform vertraut `X-Forwarded-User` (Authorizer `header`). Sie darf deshalb **nur intern** erreichbar sein, also nur über dieses Gateway und den Chat (oauth2-proxy), nie direkt von außen.

## Konfiguration

| Variable | Standard | Bedeutung |
|---|---|---|
| `PUBLIC_URL` | – (Pflicht) | Öffentliche Adresse, z. B. `https://wingman-api.example.com` |
| `OIDC_ISSUER` | – (Pflicht) | z. B. `https://auth.example.com/realms/example` |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | – (Pflicht) | Vertraulicher Keycloak-Client |
| `SESSION_SECRET` | – (Pflicht) | Mindestens 32 Zeichen, z. B. `openssl rand -hex 32` |
| `UPSTREAM_URL` | `http://platform:8080` | Interne Adresse der Wingman-Plattform |
| `UPSTREAM_TOKEN` | leer | Optionales Bearer-Token zur Plattform |
| `ACCESS_ROLE` | `access_wingman` | Realm-Rolle, die Schlüssel erstellen und benutzen darf |
| `ADMIN_ROLE` | `wingman_api_admin` | Realm-Rolle für die Verwaltung |
| `MAX_KEYS_PER_USER` | `10` | Aktive Schlüssel pro Benutzer |
| `DEFAULT_KEY_DAYS` / `MAX_KEY_DAYS` | `90` / `365` | Laufzeit der Schlüssel |
| `ALLOW_NO_EXPIRY` | `false` | Schlüssel ohne Ablaufdatum erlauben |
| `SYNC_INTERVAL` | `10m` | Keycloak-Abgleich, `0` schaltet ihn ab |
| `SYNC_REQUIRE_ROLE` | `true` | Abgleich prüft auch die Rolle (sonst nur „existiert und aktiv“) |
| `SESSION_TTL` | `8h` | Dauer einer Anmeldung |
| `DB_PATH` | `/data/gateway.db` | SQLite-Datenbank (Volume) |
| `LISTEN_ADDR` | `:8080` | |
| `LOG_LEVEL` | `info` | `debug` für mehr Ausgaben |

## Keycloak einrichten

1. Realm-Rolle `wingman_api_admin` anlegen und den Admins zuweisen. `access_wingman` gibt es schon.
2. Einen Client `wingman-api-gateway` anlegen:
   - OpenID Connect, **Client authentication an** (vertraulich), Standard Flow an, Direct Access Grants aus
   - PKCE-Methode `S256`
   - Valid redirect URIs: `https://wingman-api.example.com/callback`
   - Valid post logout redirect URIs: `https://wingman-api.example.com/*`
   - Web origins: `https://wingman-api.example.com`
3. Für den Abgleich: **Service accounts roles** am Client einschalten, dann unter *Service account roles* die Client-Rolle `realm-management` → `view-users` zuweisen.

## Deployment (Coolify)

Das Gateway ersetzt den bisherigen Caddy-Dienst `api` unter `wingman-api.example.com`. Coolify baut das Image aus diesem Repository (Build Pack *Dockerfile*). Der Container braucht:

- ein Volume für `/data`
- Zugriff auf die Plattform: im selben Docker-Netz, `UPSTREAM_URL` zeigt auf ihren internen Namen
- die Pflicht-Variablen aus der Tabelle oben

## Entwicklung

```sh
(cd web && npm ci && npm run build)   # Oberfläche nach internal/web/dist/app bauen
go test -race ./...                    # inkl. End-to-End-Test mit nachgebautem Keycloak
go run .                               # braucht die Pflicht-Variablen, DB_PATH=./dev.db
(cd web && npm run dev)                # Vite mit Live-Reload, leitet /api und /login an :8080 weiter
```

Die Oberfläche (`web/`) nutzt denselben Aufbau wie [wingman-chat](https://github.com/adrianliechti/wingman-chat): React, Tailwind CSS 4, Headless UI, lucide-Icons und sonner. Menü, Auswahlliste, Segment-Umschalter, Avatar und Bestätigungsdialog sind von dort übernommen (MIT-Lizenz, © 2024 Adrian Liechti). Der Go-Dienst bettet das gebaute Ergebnis ein und stellt dafür eine JSON-API unter `/api/` bereit. Änderungen über die API brauchen den Header `X-CSRF-Token` aus `/api/me` und eine passende `Origin`.

Aufbau:

| Paket | Inhalt |
|---|---|
| `internal/gateway` | Schlüsselprüfung und Reverse-Proxy (Streaming) |
| `internal/web` | OIDC-Login, JSON-API, Auslieferung der Oberfläche |
| `web/` | Oberfläche (React) |
| `internal/store` | SQLite: Benutzer, Schlüssel, Sitzungen, Protokoll |
| `internal/keycloak` | Abgleich mit der Keycloak-Admin-API |
| `internal/keys` | Schlüssel erzeugen und hashen |
| `internal/app` | Verdrahtung aller Teile |
