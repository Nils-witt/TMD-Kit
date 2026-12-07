package oidcauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"nilswitt.dev/tmd-kit/logout"
)

// backchannelLogoutEvent in the "events" claim tells a logout token apart
// from any other JWT the provider signs for this client.
const backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

var _ logout.TokenVerifier = (*Verifier)(nil)

type logoutTokenClaims struct {
	SID    string                     `json:"sid"`
	JTI    string                     `json:"jti"`
	Events map[string]json.RawMessage `json:"events"`
	// Nonce is kept raw so even "" or null is detectable: a logout token
	// must not carry one.
	Nonce json.RawMessage `json:"nonce"`
}

// VerifyLogoutToken validates a back-channel logout token as section 2.6 of
// OpenID Connect Back-Channel Logout 1.0 requires: signature, alg, iss, aud
// (the client ID), exp and iat, the logout event, a jti, sub or sid, and no
// nonce. Errors wrap logout.ErrInvalid.
func (v *Verifier) VerifyLogoutToken(ctx context.Context, rawToken string) (logout.Logout, error) {
	tok, err := v.logout.Verify(ctx, rawToken)
	if err != nil {
		return logout.Logout{}, fmt.Errorf("%w: logout token: %w", logout.ErrInvalid, err)
	}

	var claims logoutTokenClaims
	if err := tok.Claims(&claims); err != nil {
		return logout.Logout{}, fmt.Errorf("%w: logout token claims: %w", logout.ErrInvalid, err)
	}

	l, err := logoutFromClaims(tok.Issuer, tok.Subject, claims)
	if err != nil {
		return logout.Logout{}, fmt.Errorf("%w: logout token: %w", logout.ErrInvalid, err)
	}

	l.IssuedAt = tok.IssuedAt
	if l.IssuedAt.IsZero() {
		return logout.Logout{}, fmt.Errorf("%w: logout token: missing iat claim", logout.ErrInvalid)
	}

	return l, nil
}

func logoutFromClaims(issuer, subject string, claims logoutTokenClaims) (logout.Logout, error) {
	switch {
	case claims.JTI == "":
		return logout.Logout{}, errors.New("missing jti claim")
	case subject == "" && claims.SID == "":
		return logout.Logout{}, errors.New("neither sub nor sid claim present")
	case !isJSONObject(claims.Events[backchannelLogoutEvent]):
		return logout.Logout{}, errors.New("events claim lacks the back-channel logout event")
	case len(claims.Nonce) > 0:
		return logout.Logout{}, errors.New("nonce claim present")
	}

	return logout.Logout{
		ID: logout.ID(issuer, claims.JTI), Issuer: issuer, Subject: subject, SID: claims.SID,
	}, nil
}

func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}

	var obj map[string]json.RawMessage

	return json.Unmarshal(trimmed, &obj) == nil
}
