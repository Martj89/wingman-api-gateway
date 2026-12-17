package web

import (
	"strings"
)

// claimValue sucht einen Claim. Zuerst wird der Name als Ganzes gesucht (für
// Namen mit Punkten oder URNs), sonst als Pfad mit Punkten durch
// verschachtelte Objekte, z. B. resource_access.wingman.roles.
func claimValue(m map[string]any, path string) (any, bool) {
	if v, ok := m[path]; ok {
		return v, true
	}
	var cur any = m
	for _, part := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = obj[part]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// claimStrings liest Rollen oder Gruppen: eine Liste von Texten oder ein Text
// mit Leerzeichen oder Kommas. Objekte zählen bewusst nicht, sonst würde z. B.
// OIDC_ROLES_CLAIM=resource_access jeden Client-Namen zur Rolle machen.
func claimStrings(m map[string]any, path string) []string {
	v, ok := claimValue(m, path)
	if !ok {
		return nil
	}
	var out []string
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	case string:
		out = strings.FieldsFunc(t, func(r rune) bool { return r == ' ' || r == ',' })
	}
	return out
}

// claimString liest einen einzelnen Text-Claim.
func claimString(m map[string]any, path string) string {
	v, _ := claimValue(m, path)
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

// claimTrue erlaubt true und "true" (manche Anbieter liefern Texte).
func claimTrue(m map[string]any, path string) bool {
	v, _ := claimValue(m, path)
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true")
	}
	return false
}

// audienceHas prüft aud (Text oder Liste) und azp auf die Client-ID.
func audienceHas(m map[string]any, clientID string) bool {
	if claimString(m, "azp") == clientID {
		return true
	}
	switch t := m["aud"].(type) {
	case string:
		return t == clientID
	case []any:
		for _, e := range t {
			if e == clientID {
				return true
			}
		}
	}
	return false
}
