package app

import (
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Nur lokal: rendert die Verwaltungsseite mit Beispieldaten in eine Datei.
func TestPreviewAdmin(t *testing.T) {
	out := os.Getenv("PREVIEW_OUT")
	if out == "" {
		t.Skip()
	}
	e := newEnv(t)
	anna := e.login("u1", "anna@example.org", "Anna Beispiel", "access_wingman")
	anna.createKey("opencode MacBook")
	anna.createKey("CI-Pipeline")
	ben := e.login("u2", "ben@example.org", "Ben Muster", "access_wingman")
	ben.createKey("Laptop")
	e.login("u3", "carla@example.org", "Carla Ohneschlüssel", "access_wingman")
	admin := e.login("u9", "admin@example.org", "Admin", "wingman_api_admin", "access_wingman")
	admin.post("/admin/users/u2/disable", url.Values{"reason": {"Test"}})
	page := admin.get("/admin")
	page = page[strings.Index(page, "<!doctype"):]
	css, _ := os.ReadFile("../web/static/style.css")
	page = strings.Replace(page, `<link rel="stylesheet" href="/static/style.css">`, "<style>"+string(css)+"</style>", 1)
	page = regexp.MustCompile(`<script[^>]*></script>`).ReplaceAllString(page, "")
	os.WriteFile(out, []byte(page), 0o644)
}
