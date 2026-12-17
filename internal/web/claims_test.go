package web

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestClaims(t *testing.T) {
	var m map[string]any
	json.Unmarshal([]byte(`{
		"realm_access": {"roles": ["a", "b"]},
		"resource_access": {"wingman": {"roles": ["c"]}},
		"groups": "x, y z",
		"urn:zitadel:iam:org:project:roles": {"admin": {"1": "org"}},
		"https://example.org/roles": ["d"],
		"email_verified": "true",
		"aud": ["account", "gw"]
	}`), &m)
	for path, want := range map[string][]string{
		"realm_access.roles":                {"a", "b"},
		"resource_access.wingman.roles":     {"c"},
		"groups":                            {"x", "y", "z"},
		"urn:zitadel:iam:org:project:roles": nil,
		"https://example.org/roles":         {"d"},
		"fehlt.ganz":                        nil,
		"realm_access":                      nil,
	} {
		if got := claimStrings(m, path); !slices.Equal(got, want) {
			t.Errorf("%s: %v, erwartet %v", path, got, want)
		}
	}
	if !claimTrue(m, "email_verified") || claimTrue(m, "fehlt") {
		t.Error("claimTrue")
	}
	if !audienceHas(m, "gw") || audienceHas(m, "andere") {
		t.Error("audienceHas")
	}
}
