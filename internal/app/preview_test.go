package app

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Martj89/wingman-api-gateway/internal/store"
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
	bens, _ := e.st.ListKeys(t.Context(), store.KeyFilter{UserSub: "u2"})
	admin.post("/admin/keys/"+bens[0].ID+"/revoke", nil)
	annas, _ := e.st.ListKeys(t.Context(), store.KeyFilter{UserSub: "u1"})
	anna.post("/keys/"+annas[0].ID+"/revoke", nil)
	css, _ := os.ReadFile("../web/static/style.css")
	write := func(name, page string) {
		page = page[strings.Index(page, "<!doctype"):]
		page = strings.Replace(page, `<link rel="stylesheet" href="/static/style.css">`, "<style>"+string(css)+"</style>", 1)
		page = regexp.MustCompile(`<script[^>]*></script>`).ReplaceAllString(page, "")
		os.WriteFile(filepath.Join(out, name), []byte(page), 0o644)
	}
	write("admin.html", admin.get("/admin?all=1"))
	write("keys.html", anna.get("/"))
}
