package mcptoken

import "testing"

func TestRegistry_Grantable(t *testing.T) {
	t.Parallel()

	r := newRegistry([]Scope{{Name: "maps:read"}, {Name: "maps:*"}, {Name: "map:{id}"}, {Name: "function:{id}@{scope}"}})

	for grant, want := range map[string]bool{
		"maps:read":               true,
		"maps:*":                  true,
		"maps:write":              false,
		"map:0193a1b2-c3d4":       true,
		"map:":                    false,
		"map:a b":                 false,
		"map:{id}":                false,
		"function:f1@global":      true,
		"function:f1@":            false,
		"xmaps:read":              false,
		"maps:readx":              false,
		"function:f1@s1@s2 extra": false,
	} {
		if got := r.grantable(grant); got != want {
			t.Errorf("grantable(%q) = %t, want %t", grant, got, want)
		}
	}
}
