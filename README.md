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
- Login per OIDC Authorization Code mit PKCE (S256), State und Nonce. Rollen kommen aus signierten Tokens (ID- und Access-Token) des Anbieters, optional zusätzlich vom Userinfo-Endpunkt.
- Sitzungen liegen serverseitig. Das Cookie ist `HttpOnly`, `Secure` und `SameSite=Lax`. Änderungen über die API sind per CSRF-Header und Origin-Prüfung geschützt.
- Strenge CSP ohne Inline-Skripte, `frame-ancestors 'none'`, HSTS.
- **Keycloak-Abgleich** (alle 10 Minuten): Wird ein Benutzer in Keycloak gelöscht, deaktiviert oder verliert er die Rolle, werden seine Schlüssel gesperrt. Bekommt er den Zugriff zurück, wird diese Sperre aufgehoben. Sperren durch einen Admin bleiben bestehen.

> Die Plattform vertraut `X-Forwarded-User` (Authorizer `header`). Sie darf deshalb **nur intern** erreichbar sein, also nur über dieses Gateway und den Chat (oauth2-proxy), nie direkt von außen.

## Konfiguration

| Variable | Standard | Bedeutung |
|---|---|---|
| `PUBLIC_URL` | – (Pflicht) | Öffentliche Adresse, z. B. `https://wingman-api.example.com` |
| `OIDC_ISSUER` | – (Pflicht) | z. B. `https://auth.example.com/realms/example` |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | – (Pflicht) | Vertraulicher OIDC-Client |
| `SESSION_SECRET` | – (Pflicht) | Mindestens 32 Zeichen, z. B. `openssl rand -hex 32` |
| `UPSTREAM_URL` | `http://platform:8080` | Interne Adresse der Wingman-Plattform |
| `UPSTREAM_TOKEN` | leer | Optionales Bearer-Token zur Plattform |
| `ACCESS_ROLE` | `access_wingman` | Rolle/Gruppe, die Schlüssel erstellen und benutzen darf. `*` = jeder angemeldete Benutzer |
| `ADMIN_ROLE` | `wingman_api_admin` | Rolle/Gruppe für die Verwaltung (`*` ist nicht erlaubt) |
| `MAX_KEYS_PER_USER` | `10` | Aktive Schlüssel pro Benutzer |
| `DEFAULT_KEY_DAYS` / `MAX_KEY_DAYS` | `90` / `365` | Laufzeit der Schlüssel |
| `ALLOW_NO_EXPIRY` | `false` | Schlüssel ohne Ablaufdatum erlauben |
| `SYNC_INTERVAL` | `10m` bei Keycloak, sonst `0` | Keycloak-Abgleich, `0` schaltet ihn ab |
| `SYNC_REQUIRE_ROLE` | `true` | Abgleich prüft auch die Rolle (sonst nur „existiert und aktiv“) |
| `KEYCLOAK_ADMIN_URL` | aus dem Issuer | Admin-API des Realms, falls sie unter einer anderen Adresse liegt, z. B. `https://kc-admin.intern/admin/realms/example` |
| `SESSION_TTL` | `8h` | Dauer einer Anmeldung |
| `DB_PATH` | `/data/gateway.db` | SQLite-Datenbank (Volume) |
| `LISTEN_ADDR` | `:8080` | |
| `LOG_LEVEL` | `info` | `debug` für mehr Ausgaben |

### OIDC-Anbieter

Das Gateway funktioniert mit jedem OpenID-Connect-Anbieter (Keycloak, Authentik, Zitadel, Entra ID, Authelia …). Alles ist über Umgebungsvariablen einstellbar:

| Variable | Standard | Bedeutung |
|---|---|---|
| `OIDC_SCOPES` | `openid profile email` | Angefragte Scopes, getrennt durch Leerzeichen oder Kommas. `openid` wird immer ergänzt |
| `OIDC_ROLES_CLAIM` | `realm_access.roles` | Claim(s) mit Rollen oder Gruppen, mehrere mit Komma. Punkte gehen in verschachtelte Objekte; ein Name, den es als Ganzes gibt (z. B. `https://example.org/roles`), wird direkt genommen. Erlaubt sind Listen oder Texte mit Leerzeichen/Kommas |
| `OIDC_EMAIL_CLAIM` | `email` | Claim mit der E-Mail. Sie ist die Identität gegenüber Plattform und Insights |
| `OIDC_NAME_CLAIM` | `name` | Anzeigename; fehlt er, gilt `preferred_username` |
| `OIDC_REQUIRE_EMAIL_VERIFIED` | `false` | Nur Benutzer mit `email_verified: true` zulassen. **Bei Anbietern mit Selbstregistrierung einschalten**, sonst kann sich jemand mit fremder E-Mail als diese Person ausgeben |
| `OIDC_USERINFO` | `false` | Zusätzlich die Claims vom Userinfo-Endpunkt lesen (für Anbieter, die Gruppen nicht ins Token schreiben) |
| `OIDC_LOGOUT_URL` | aus der Discovery | Abmeldeadresse des Anbieters; `off` meldet nur hier ab |

Gelesen werden Claims aus dem ID-Token, aus dem Access-Token (nur wenn es ein gültig signiertes JWT des Anbieters für diesen Client ist: gleicher `sub`, `azp` oder `aud` = Client-ID) und, falls eingeschaltet, vom Userinfo-Endpunkt. Die Redirect-URI ist immer `PUBLIC_URL` + `/callback`.

Beispiele:

| Anbieter | Einstellungen |
|---|---|
| Keycloak, Realm-Rollen | Standard |
| Keycloak, Client-Rollen | `OIDC_ROLES_CLAIM=resource_access.wingman-api-gateway.roles` |
| Keycloak, Gruppen | Mapper „Group Membership“ (ohne vollen Pfad) am Client, `OIDC_ROLES_CLAIM=groups` |
| Authentik, Authelia | `OIDC_SCOPES=openid profile email groups`, `OIDC_ROLES_CLAIM=groups`, `SYNC_INTERVAL=0` |
| Entra ID | `OIDC_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0`, App-Rollen im Claim `roles`: `OIDC_ROLES_CLAIM=roles`; E-Mail ggf. `OIDC_EMAIL_CLAIM=preferred_username` |
| Jeder darf Schlüssel haben | `ACCESS_ROLE=*`, Admins weiter per `ADMIN_ROLE` |

Der **Abgleich** (Sperren gelöschter oder deaktivierter Benutzer) nutzt die Keycloak-Admin-API und ist nur bei Keycloak möglich. Er prüft Rollen aus `realm_access.roles` und `resource_access.<client>.roles`. Bei anderen Claims (z. B. Gruppen) prüft er nur, ob der Benutzer existiert und aktiv ist. Bei anderen Anbietern gilt: Ein Benutzer, der den Zugriff verliert, kann sich nicht mehr anmelden, aber seine Schlüssel laufen weiter, bis ein Admin ihn sperrt oder sie ablaufen.

## Keycloak einrichten

1. Realm-Rolle `wingman_api_admin` anlegen und den Admins zuweisen. `access_wingman` gibt es schon.
2. Einen Client `wingman-api-gateway` anlegen:
   - OpenID Connect, **Client authentication an** (vertraulich), Standard Flow an, Direct Access Grants aus
   - PKCE-Methode `S256`
   - Valid redirect URIs: `https://wingman-api.example.com/callback`
   - Valid post logout redirect URIs: `https://wingman-api.example.com/*`
   - Web origins: `https://wingman-api.example.com`
3. Für den Abgleich: **Service accounts roles** am Client einschalten, dann unter *Service account roles* die Client-Rolle `realm-management` → `view-users` zuweisen. Werden Client-Rollen genutzt (`resource_access.<client>.roles`), zusätzlich `view-clients`.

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
