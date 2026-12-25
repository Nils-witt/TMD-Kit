# TMD-Kit

`nilswitt.dev/tmd-kit` holds the Go packages every TMD service shares. With it, service discovery, sign-outs, tokens, health endpoints and logging work the same in the API, the tile server, the address server and the units server.

tmd-kit is a library: it has no binary, no image and no settings of its own. These docs are for the authors of the services that use it. To report a vulnerability, see [SECURITY.md](https://github.com/Nils-witt/TMD-Kit/blob/main/SECURITY.md).

## Packages

| Package | What |
|---|---|
| `servicebus` | Service discovery and token hand-over over RabbitMQ (topic exchange `tmd.services`), HMAC-signed with the shared secret; tokens travel sealed with AES-GCM ([Message buses](user/buses.md#service-discovery-servicebus)) |
| `logout`, `logoutbus` | OIDC back-channel logouts: which access tokens a logout revokes, and sharing logouts between the services (fanout exchange `oidc.logout`) ([Message buses](user/buses.md#sign-outs-logout-and-logoutbus)) |
| `userbus` | User events from the API (fanout exchange `tmd.users`); today `user.disabled`, which revokes the user's static tokens everywhere ([Message buses](user/buses.md#user-events-userbus)) |
| `oidcauth` | Validation of the provider's access tokens and back-channel logout tokens, with trusted (`OIDC_TRUSTED_ISSUERS`) and read-only (`OIDC_READONLY_ISSUERS`) issuers; `oidctest` is a fake provider for tests ([Authentication](user/auth.md)) |
| `auth` | The gin middleware in front of a service's API: OIDC access tokens, the service's static API tokens, and MCP tokens on `/mcp` only ([Authentication](user/auth.md)) |
| `proxyauth` | Client certificates: which requests a trusted mTLS proxy vouches for, by the certificate's common name ([Authentication](user/auth.md#client-certificates-proxyauth)) |
| `tokens`, `tokens/apitoken`, `tokens/mcptoken`, `tokens/tokenhttp` | Static API tokens and MCP tokens: format, PostgreSQL tables and goose migrations, issuing, checking, revoking, adding a scope to an MCP token, and the token routes ([Static API and MCP tokens](user/tokens.md)) |
| `replica` | Read-only copies of a service's database: a signed change log, snapshots, and syncing from the source or from another copy ([Read-only caches](user/replica.md)) |
| `instance` | A service's part in a stack with read-only caches: configuration, the identity shared with the API, following the cloud and refusing writes ([Read-only caches](user/replica.md#a-service-of-the-stack-instance)) |
| `offlinepass` | The read-only sign-in at a cache while the OpenID provider cannot be reached ([Read-only caches](user/replica.md#signing-in-without-the-provider-offlinepass)) |
| `screentoken` | Lets a screen, a browser without a signed-in user, load the map overlays it was sent ([Authentication](user/auth.md#screens-screentoken)) |
| `health` | `GET /health`, `GET /ready`, `GET /api/status` and the `healthcheck` subcommand of the distroless images ([Health, logging and build info](user/runtime.md)) |
| `buildinfo` | The build of the running binary, set with `-ldflags` |
| `logging` | The slog logger, configured by `LOG_LEVEL` and `LOG_FORMAT`, with request IDs |
| `configlog` | Logs every environment variable a service reads at startup, secrets masked ([Health, logging and build info](user/runtime.md#startup-configuration-configlog)) |
| `serverid`, `serverkey` | A persistent instance UUID and RSA key pair in the keys directory (the tile and units servers' sync) |

## How these docs are organized

| Section | What it covers |
|---|---|
| **External components** | What the packages talk to: RabbitMQ, PostgreSQL, the OpenID provider |
| **Configuration** | The environment variable names the kit's config structs give every service |
| **Using the packages** | How a service wires the packages in, and the contracts they keep between services |
| **Development** | Working on the kit: checks, contract tests, releasing |

The kit has no runtime configuration of its own: the tokens it manages are issued in each service's UI or through its token routes.

## Quick start

```sh
go get nilswitt.dev/tmd-kit@latest
```

Then read [Getting started](user/README.md).
