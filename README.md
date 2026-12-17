# TMD-Kit

`nilswitt.dev/tmd-kit`: the Go packages every TMD service shares, so service discovery, sign-outs, tokens, health endpoints and logging work the same in the API, the tile server, the address server and the units server.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Features

| Package | What |
|---|---|
| `servicebus` | Service discovery and token hand-over over RabbitMQ (topic exchange `tmd.services`), HMAC-signed with the shared secret; tokens travel sealed with AES-GCM |
| `logout`, `logoutbus` | OIDC back-channel logouts: which access tokens a logout revokes, and sharing logouts between the services (fanout exchange `oidc.logout`) |
| `userbus` | User events from the API (fanout exchange `tmd.users`); today `user.disabled`, which revokes the user's static tokens everywhere |
| `oidcauth` | Validation of the provider's access tokens and back-channel logout tokens, with trusted (`OIDC_TRUSTED_ISSUERS`) and read-only (`OIDC_READONLY_ISSUERS`) issuers; `oidctest` is a fake provider for tests |
| `auth` | The gin middleware in front of a service's API: OIDC access tokens, the service's static API tokens, and MCP tokens on `/mcp` only |
| `tokens`, `tokens/apitoken`, `tokens/mcptoken`, `tokens/tokenhttp` | Static API tokens and MCP tokens: format, PostgreSQL tables and goose migrations, issuing, checking, revoking, adding a scope to an MCP token, and the `/api/tokens`, `/api/mcp-tokens` and `/api/service-accounts/{name}/tokens` routes |
| `health` | `GET /health`, `GET /ready`, `GET /api/status` and the `healthcheck` subcommand of the distroless images |
| `buildinfo` | The build of the running binary, set by `-ldflags "-X nilswitt.dev/tmd-kit/buildinfo.Version=… -X ….Commit=… -X ….BuildTime=…"` |
| `logging` | The slog logger, configured by `LOG_LEVEL` and `LOG_FORMAT` (`json` or `text`), with request IDs |
| `serverid`, `serverkey` | A persistent instance UUID and RSA key pair in the keys directory (the tile and units servers' sync) |

### Wire formats

The messages of `tmd.services`, `oidc.logout` and `tmd.users` are pinned by contract tests (`*/contract_test.go`) with golden messages, so services on different kit versions keep understanding each other.

### Token format

`tmd_<service>_<kind>_<secret>`: the service's short name (`api`, `tiles`, `address`, `units`), `api` or `mcp`, and 32 random bytes in 43 base62 characters. Only the SHA-256 of the whole token is stored. Secret scanners match it with

```
tmd_[a-z][a-z0-9-]{0,62}_(?:api|mcp)_[0-9A-Za-z]{43}
```

which `.gitleaks.toml` registers for gitleaks; register the same pattern as a custom secret-scanning pattern on GitHub.

## Dependencies

- Go 1.27
- RabbitMQ for the buses, PostgreSQL for the tokens (in the services that use them)
- Docker for the tests that start RabbitMQ and PostgreSQL containers

## Quick start

```sh
go get nilswitt.dev/tmd-kit@latest
```

```go
import (
	"nilswitt.dev/tmd-kit/health"
	"nilswitt.dev/tmd-kit/logging"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == health.CommandName {
		os.Exit(health.Command(os.Stderr, "HTTP_ADDR", ":8080"))
	}

	log := logging.New(os.Stdout, cfg.Logging) // cfg embeds logging.Config
	// …
}
```

A service runs `tokens.Migrate` after its own migrations, and mounts `auth.Middleware` before `tokenhttp.Register` and its own routes.

## Configuration

tmd-kit reads no environment itself. Services embed its config structs in their caarlos0/env `Config`, so every service uses the same names:

| Struct | Variables |
|---|---|
| `logging.Config` | `LOG_LEVEL` (default `info`), `LOG_FORMAT` (default `json`) |
| `oidcauth.Config` | `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_AUDIENCE`, `OIDC_GROUPS_CLAIM`, `OIDC_TRUSTED_ISSUERS`, `OIDC_READONLY_ISSUERS`, `OIDC_DISCOVERY_TIMEOUT` |

## Development

```sh
make hooks        # enable the pre-commit hook
make lint test    # golangci-lint and the tests (Docker for the broker and database tests)
make check        # lint, govulncheck and tests, as CI runs them
./actions.sh      # the CI workflow's jobs, locally (./actions.sh -l lists them)
```

`TEST_AMQP_URL` and `TEST_POSTGRES_URL` point the tests at running servers instead of containers. The database behind `TEST_POSTGRES_URL` is wiped.

CI compares the shared section of `CLAUDE.md` with the TMD root's copy. The TMD repository is private, so the check reads it with the Actions secret `TMD_ROOT_TOKEN`, a fine-grained token that can only read Nils-witt/TMD's contents.

## Releasing

Tag the commit `vX.Y.Z` and push the tag: Go fetches the module from the tag, and the release workflow publishes the release notes. Services then update with `go get nilswitt.dev/tmd-kit@vX.Y.Z`.

## License

GPL-3.0, see `LICENSE` and `COPYING`.
