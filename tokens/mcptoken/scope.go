package mcptoken

import (
	"regexp"
	"strings"
)

// Scope is a grant a service offers MCP tokens, e.g. "maps:read". A Name may
// hold one placeholder in braces, e.g. "map:{id}" or "function:{id}@{scope}":
// each matches a value without spaces or braces, so the token can be
// granted "map:0193…".
type Scope struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// matcher returns the regexp of s's grants.
func (s Scope) matcher() *regexp.Regexp {
	var b strings.Builder

	b.WriteString("^")

	rest := s.Name
	for {
		i := strings.IndexByte(rest, '{')
		j := strings.IndexByte(rest, '}')

		if i < 0 || j < i {
			b.WriteString(regexp.QuoteMeta(rest))
			break
		}

		b.WriteString(regexp.QuoteMeta(rest[:i]))
		b.WriteString(`[^\s{}]+`)

		rest = rest[j+1:]
	}

	b.WriteString("$")

	return regexp.MustCompile(b.String())
}

// registry is the scopes a service offers.
type registry struct {
	scopes   []Scope
	matchers []*regexp.Regexp
}

func newRegistry(scopes []Scope) registry {
	r := registry{scopes: scopes}
	for _, s := range scopes {
		r.matchers = append(r.matchers, s.matcher())
	}

	return r
}

// grantable reports whether grant is one of the scopes or matches one.
func (r registry) grantable(grant string) bool {
	for _, m := range r.matchers {
		if m.MatchString(grant) {
			return true
		}
	}

	return false
}
