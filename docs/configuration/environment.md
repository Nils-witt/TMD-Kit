# Environment variables

tmd-kit reads no environment itself. Services embed its config structs in their caarlos0/env `Config`, so every service uses the same names for the same settings.

## `logging.Config`

| Variable | Default | Meaning |
|---|---|---|
| `LOG_LEVEL` | `info` | Minimum level written: `debug`, `info`, `warn` or `error` |
| `LOG_FORMAT` | `json` | `json` or `text` |

## `oidcauth.Config`

| Variable | Default | Meaning |
|---|---|---|
| `OIDC_ISSUER` | required | The provider's issuer URL for this service's application |
| `OIDC_CLIENT_ID` | required | The application's client ID |
| `OIDC_AUDIENCE` | `OIDC_CLIENT_ID` | The audience access tokens must be issued for |
| `OIDC_GROUPS_CLAIM` | `groups` | The claim holding the user's groups |
| `OIDC_TRUSTED_ISSUERS` | empty | Comma-separated issuers of other applications whose users get full access, for the same audience |
| `OIDC_READONLY_ISSUERS` | empty | Comma-separated issuers whose principals are read-only, whatever their audience |
| `OIDC_DISCOVERY_TIMEOUT` | `15s` | Bound on discovering every issuer at startup |
| `OIDC_CACHE_DIR` | empty | Where to keep the discovery documents and key sets, so the service starts and checks tokens while the provider cannot be reached. Whoever can write there can forge tokens. Empty keeps nothing |

Pass `cfg.OIDC.Options()` to `oidcauth.New`.

## Settings the services name themselves

The other packages take an `Options` struct, so each service picks the variable names. They agree on these:

| Setting | Package | Note |
|---|---|---|
| The broker URL | `servicebus`, `logoutbus`, `userbus` | `amqp://user:pass@host:5672/vhost`, or `amqps://` for TLS |
| The shared service secret | `servicebus` | The same in every service, at least 32 bytes (`servicebus.MinSecretLen`) |
| The keys directory | `serverid`, `serverkey` | Holds `server.uuid` and the RSA key pair; keep it on a volume |
| The listen address | `health.Command` | The `healthcheck` subcommand reads it from the variable the service names, e.g. `HTTP_ADDR` |

Each service's docs list its own variables.
