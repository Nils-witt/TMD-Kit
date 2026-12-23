# Authentication

## Access tokens: `oidcauth`

`oidcauth.Verifier` validates the OAuth 2.0 JWT access tokens of the OpenID provider (Authentik) with discovery and each issuer's JWKS. It accepts tokens of three kinds of issuer:

| Issuer | Variable | Audience | Access |
|---|---|---|---|
| The provider's issuer | `OIDC_ISSUER` | `OIDC_AUDIENCE` (default `OIDC_CLIENT_ID`) | Full |
| Trusted issuers | `OIDC_TRUSTED_ISSUERS` | The same audience | Full: other applications of the provider whose users act here |
| Read-only issuers | `OIDC_READONLY_ISSUERS` | Any | The principal is `ReadOnly`; the service decides which routes it may use |

Each token is checked against its own issuer's key set, so one issuer's key never vouches for a token that claims another issuer. The verifier also validates back-channel logout tokens.

With `OIDC_CACHE_DIR` the discovery documents and key sets are kept on disk and used while the provider cannot be reached ([Read-only caches](replica.md)).

For tests, `oidcauth/oidctest` runs a fake provider that issues tokens.

## The middleware: `auth`

`auth.Middleware` is the bearer-token middleware in front of a service's API. It accepts:

- **OIDC access tokens**, on any route, unless a back-channel logout revoked them;
- **the service's static API tokens**, `tmd_<service>_api_…`, except on the MCP endpoint;
- **the service's MCP tokens**, `tmd_<service>_mcp_…`, only on the MCP endpoint (`/mcp` by default, `Options.MCPPath`) and only from the `Authorization` header.

Any other bearer, including another service's tokens, gets 401. Tokens come from the `Authorization` header. With `Options.AllowQueryToken`, OIDC and API tokens are also read from `?token=`, for clients that can't set headers, such as map tile URLs and WebSockets.

The handler reads the caller with `auth.From(c)` or `auth.FromContext(ctx)`:

| Field | Meaning |
|---|---|
| `Method` | `oidc`, or the kind of static token |
| `Subject` | The OIDC `sub`, or a token's owner: a user's `sub` or `service:<client>` |
| `OwnerKind` | `user` or `service` |
| `ReadOnly` | Set for the tokens of a read-only issuer |
| `Scopes` | What an MCP token holds now; check with `HasScope` |
| `ExpiresAt` | When the credential expires; zero for never |

`IsOIDC()` is true for a sign-in with the provider with full access, which is what the token routes require.

## Back-channel logouts: `logout`

`logout.Service` applies sign-outs at the provider: those it receives as OIDC back-channel logout tokens, and those another service received, which arrive over `logoutbus` ([Message buses](buses.md#sign-outs-logout-and-logoutbus)). A logout revokes the provider's access tokens issued before it, and ends the service's own sessions started before it when it has any. Logouts are kept for `DefaultRetention` (24 hours).

`logout.ID(issuer, jti)` names a logout; it is part of the wire contract.
