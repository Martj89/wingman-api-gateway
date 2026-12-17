package web

import (
	"strings"
)

// claimValue looks up a claim. The name is first looked up as a whole (for
// names containing dots or URNs), otherwise as a dotted path through nested
// objects, e.g. resource_access.wingman.roles.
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

// claimStrings reads roles or groups: a list of strings or a string separated
// by spaces or commas. Objects deliberately don't count, otherwise e.g.
// OIDC_ROLES_CLAIM=resource_access would turn every client name into a role.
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

// claimString reads a single string claim.
func claimString(m map[string]any, path string) string {
	v, _ := claimValue(m, path)
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

// claimTrue accepts true and "true" (some providers send strings).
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

// audienceHas checks aud (string or list) and azp for the client ID.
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
