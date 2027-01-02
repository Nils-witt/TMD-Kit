# Authentication

## Access tokens: `oidcauth`

`oidcauth.Verifier` validates the OAuth 2.0 JWT access tokens of the OpenID provider (Authentik) with discovery and each issuer's JWKS. It accepts tokens of three kinds of issuer:

| Issuer | Variable | Audience | Access |
|---|---|---|---|
| The provider's issuer | `OIDC_ISSUER` | `OIDC_AUDIENCE` (default `OIDC_CLIENT_ID`) | Full |
| Trusted issuers | `OIDC_TRUSTED_ISSUERS` | The same audience | Full: other applications of the provider whose users act here |
| Read-only issuers | `OIDC_READONLY_ISSUERS` | Any | The principal is `ReadOnly`; the service decides which routes it may use |

Each token is checked against its own issuer's key set, so one issuer's key never vouches for a token that claims another issuer. The verifier also validates back-channel logout tokens.

The provider signs more than access tokens with the same key, and a logout revokes tokens by when they were issued. So a token is also refused:

- **Without the claims `scope` and `azp`** (or RFC 9068's `client_id`), which ID tokens lack. Authentik sends `scope` since 2025.10; older versions are not supported.
- **Without `iat`**, or with one in the future.
- **When it is valid for longer than `OIDC_MAX_TOKEN_LIFETIME`** (24 hours): logouts would be forgotten before it ends.

The caller only gets a 401. The log names the reason, once for each issuer, as it is a setting of the provider that refuses everyone.

The provider is asked for its keys at most every 30 seconds, and for at most 10 seconds, however many tokens with a wrong signature arrive. A new signing key is therefore accepted up to 30 seconds late.

With `OIDC_CACHE_DIR` the discovery documents and key sets are kept on disk and used while the provider cannot be reached ([Read-only caches](replica.md)).

For tests, `oidcauth/oidctest` runs a fake provider that issues tokens. A test with a provider of its own must send `scope` and `azp`.

## The middleware: `auth`

`auth.Middleware` is the bearer-token middleware in front of a service's API. It accepts:

- **OIDC access tokens**, on any route, unless a back-channel logout revoked them;
- **the service's static API tokens**, `tmd_<service>_api_…`, except on the MCP endpoint;
- **the service's MCP tokens**, `tmd_<service>_mcp_…`, only on the MCP endpoint (`/mcp` by default, `Options.MCPPath`) and only from the `Authorization` header.

Any other bearer, including another service's tokens, gets 401. Tokens come from the `Authorization` header. With `Options.AllowQueryToken`, OIDC and API tokens are also read from `?token=`, for clients that can't set headers, such as map tile URLs and WebSockets.

The handler reads the caller with `auth.From(c)` or `auth.FromContext(ctx)`:

| Field | Meaning |
|---|---|
| `Method` | `oidc`, the kind of static token, or `client_certificate`, which a service sets itself (see below) |
| `Subject` | The OIDC `sub`, or a token's owner: a user's `sub` or `service:<client>` |
| `OwnerKind` | `user` or `service` |
| `ReadOnly` | Set for the tokens of a read-only issuer |
| `Scopes` | What an MCP token holds now; check with `HasScope` |
| `ExpiresAt` | When the credential expires; zero for never |

`IsOIDC()` is true for a sign-in with the provider with full access, which is what the token routes require.

## Failed sign-ins: `auth.FailureLimiter`

`auth.FailureLimiter` bounds how many credentials one client address can try: after `RATE_LIMIT_AUTH_FAILURES_PER_MINUTE` different rejected ones within a minute, it gets 429 with `Retry-After`.

```go
limiter := auth.NewFailureLimiter(cfg.AuthFailures, cfg.ProxyAuth.TrustedProxies.ClientAddr)
authed := engine.Group("", limiter.Wrap(authenticate))
```

- Wrap the authentication itself, and only on routes that need one: any answer other than 401 counts as accepted.
- Users behind one address don't lock each other out: a credential counts once however often it is sent, and one that was accepted within the last hour always passes. A new sign-in from that address has to wait.
- An IPv6 address counts as its /64 network.
- An address that is not known is not limited. That is so behind a proxy that forwards addresses but is missing in `TRUSTED_PROXIES`, where all clients would seem to be one.
- Use `Allow` and `Record` where the token arrives later, such as in a WebSocket message.

## Client certificates: `proxyauth`

A reverse proxy that terminates mTLS names the client it verified in a header, by the certificate's common name. `proxyauth.Authenticator` decides for every service in the same way whether that name authenticates a request:

- **Only from `TRUSTED_PROXIES`**, judged by the direct peer. From anyone else the header is ignored and logged.
- **Only once.** A repeated header is ignored and logged: the proxy appended its value to the client's own instead of overwriting it.
- **A token wins.** With an `Authorization` header the certificate is not looked at, not even when the token is rejected. A service that also takes tokens from elsewhere, such as `?token=`, checks for those first.
- **Never on a WebSocket handshake**, which any site could open in the user's name. An endpoint that checks the `Origin` header itself calls `CommonNameForWebSocket`.

- **No writes from other sites.** A browser adds the certificate by itself, so a request other than GET, HEAD or OPTIONS that it sends for another site doesn't count, unless that site is one of the service's CORS origins. Clients that are not browsers are not affected.

```go
certificates, err := proxyauth.New(cfg.ProxyAuth, corsOrigins)
// ...
if name, ok := certificates.CommonName(r); ok {
    // Find the user by username, or by email with proxyauth.MatchEmail.
}
```

The service finds the user, by the same rules everywhere: a name that is no user's, a disabled user's or several users' gets 401, and a known one acts as that user, writes included. Only the token routes refuse certificates. Where the users come from differs:

| Service | Its users |
|---|---|
| API | The LDAP directory |
| Tile server | Its accounts, created by the first access token of a user |
| address-serv | Who signed in there with a full-access token, with the groups that token named |

A service with its own list wraps its `userbus` handler in `userbus.DisableUsers`, so that a user disabled in the directory is no longer found ([User events](buses.md#user-events-userbus)).

## Back-channel logouts: `logout`

`logout.Service` applies sign-outs at the provider: those it receives as OIDC back-channel logout tokens, and those another service received, which arrive over `logoutbus` ([Message buses](buses.md#sign-outs-logout-and-logoutbus)). A logout revokes the provider's access tokens issued before it, and ends the service's own sessions started before it when it has any. Logouts are kept for `DefaultRetention` (48 hours).

A logout that is forgotten too early lets the tokens it revoked work again. A service therefore checks its configuration with `logout.CheckRetention(retention, cfg.OIDC.MaxTokenLifetime)` at the start, and the API also passes the lifetime of its offline passes.

`logout.ID(issuer, jti)` names a logout; it is part of the wire contract.

## Screens: `screentoken`

A screen shows a dashboard without a user signed in, so it has no access token for the tile server. The API gives it a JWT signed with the API's `serverkey`, valid for 10 minutes (`TTL`). It names the screen, the maps of the map view it was sent, and the user who sent it.

- The API issues it with `Issuer.Issue` and serves its public key with `KeyHandler` at `KeyPath` (`/auth/screen-key`), without a sign-in.
- The tile server picks these tokens by their issuer (`TokenIssuer`) and checks them with `Verifier`. It must let a token read only the maps it names, and only those its user may see at that moment, so taking a map away from the user takes it away from the screen too.
- The verifier fetches the key with the first token, and again when a signature does not match, at most every 30 seconds. An error that does not wrap `ErrInvalid` means the key could not be fetched, not that the token is wrong.
- Whoever answers `Options.KeyURL` can forge tokens: use the API's address inside the deployment, or https.
- `ErrInvalid` also covers offline passes and any other JWT signed with the same key.
