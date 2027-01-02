# Static API and MCP tokens

Every TMD service offers the same two kinds of static token, stored in its own PostgreSQL database:

| Kind | Package | Where it works |
|---|---|---|
| API token, `tmd_<service>_api_…` | `tokens/apitoken` | Every route of the service except the MCP endpoint |
| MCP token, `tmd_<service>_mcp_…` | `tokens/mcptoken` | Only the MCP endpoint, within the scopes granted |

## Token format

`tmd_<service>_<kind>_<secret>`: the service's short name (`api`, `tiles`, `address`, `units`), `api` or `mcp`, and 32 random bytes in 43 base62 characters. Only the SHA-256 of the whole token is stored; the UI shows a hint of it. Secret scanners match it with

```
tmd_[a-z][a-z0-9-]{0,62}_(?:api|mcp)_[0-9A-Za-z]{43}
```

which `.gitleaks.toml` registers for gitleaks. Register the same pattern as a custom secret-scanning pattern on GitHub.

## Owners

A token belongs to a user (their `sub`) or to a service account (`service:<client>`). When the API reports a user disabled (`userbus`), `tokens.Store.RevokeOwner` revokes every token of theirs in every service.

## MCP scopes

The service registers the scopes it offers and an `Authorizer`. A token never exceeds its owner's current rights: on every request the `Authorizer` says which of the granted scopes the owner still holds, and the token holds only those. A scope can be added to an existing MCP token.

## Routes: `tokenhttp`

`tokenhttp.Register` serves the same routes in every service:

| Route | What |
|---|---|
| `GET /api/tokens`, `POST /api/tokens`, `DELETE /api/tokens/{id}` | The caller's API tokens: list, issue, revoke |
| `GET /api/mcp-tokens`, `POST /api/mcp-tokens`, `DELETE /api/mcp-tokens/{id}` | The caller's MCP tokens |
| `GET /api/mcp-tokens/scopes` | The scopes a token may get |
| `GET`, `POST /api/service-accounts/{name}/tokens`, `DELETE /api/service-accounts/{name}/tokens/{id}` | A service account's tokens |

Every route needs a sign-in with the provider with full access: a static token never manages tokens, so a leaked one can't mint more. Owners manage their own tokens only. The service account routes are for members of the admin group (`Options.AdminGroup`, the service's `ADMIN_GROUP`), who can't manage other users' tokens. A service without MCP tokens passes a nil `MCPTokens`, and its MCP routes are left out.

### Limits

A static token outlives the access token it was issued with, so a stolen access token must not be enough to get one. `tokenhttp.Config`, embedded in `Options`, sets:

- **`TOKEN_LOGIN_MAX_AGE`**: issuing needs a login at the provider within this time, by the `auth_time` of the access token. Renewing a token keeps it, so a stolen refresh token does not help either. Otherwise the answer is 403 with the problem type `urn:universam:problem:login-required`; the client signs in again with `prompt=login`.
- **`TOKEN_MAX_LIFETIME`**: no token is valid for longer. A later `expires_at` is a 400, and a token without one gets the latest possible. Tokens issued before keep their expiry, also if they have none.

The lists say what applies: `max_lifetime_seconds` (null for no limit) and `login_required`. `apitoken.Issue` and `Replace`, which services call themselves, are not limited.

Every change is logged. `Options.OnChange` also gets it, for the service's audit log.

## Tables

`tokens.Migrate` creates the tables with goose and its own version table, `tmd_kit_tokens_goose_db_version`. Run it after the service's own migrations. Released migrations are never edited: a change is a new migration.
