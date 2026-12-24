# Health, logging and build info

## Health: `health`

Every service serves the same probe and status endpoints:

| Route | Answer |
|---|---|
| `GET /health` | Liveness: 200 while the process serves HTTP |
| `GET /ready` | Readiness: 200 while every check passes and the instance is not draining for shutdown, else 503 |
| `GET /api/status` | The build (version, commit, build time), the instance and fields the service adds |

`health.Register` mounts them with a `Readiness` (the service's checks) and a `Status`.

The distroless images have no shell or curl, so their healthcheck is the binary itself: `<binary> healthcheck` probes `/health` on the address in the variable the service names, and exits non-zero when it fails. `health.Command` implements it.

## Logging: `logging`

`logging.New` builds the `log/slog` logger from `LOG_LEVEL` and `LOG_FORMAT` (`json` by default, or `text`). Every record written with a request's context carries its request ID (`logging.WithRequestID`, `logging.RequestID`).

## Startup configuration: `configlog`

`configlog.Log[config.Config](log, unset)` writes one `info` record (message `config`, attribute `setting`) for every environment variable the service's caarlos0/env struct reads, and for `TZ`:

```
HTTP_ADDR unset (default: :8080)
DATABASE_URL="postgres://app:%2A%2A%2A%2A%2Atpw42@db:5432/app"
SERVICE_DISCOVERY_SECRET="*****x7Qpz"
```

`unset` describes what an unset variable without a default stands for, e.g. `"AMQP_URL": "back-channel logouts not shared"`. Call it after the configuration has loaded.

Variables named `*_SECRET`, `*_TOKEN`, `*_PASSWORD` or `*_KEY` are masked but for their last five characters, or entirely when they have ten or fewer. So are the passwords in the URL of any variable. **Give a new variable that holds a secret one of these endings**, or its value is logged.

## Build info: `buildinfo`

Release builds set the version through the linker:

```sh
go build -ldflags "-X nilswitt.dev/tmd-kit/buildinfo.Version=v1.2.3 \
  -X nilswitt.dev/tmd-kit/buildinfo.Commit=abc123 \
  -X nilswitt.dev/tmd-kit/buildinfo.BuildTime=2026-01-01T00:00:00Z"
```

Values left unset fall back to the VCS data Go embeds when building in a git checkout. `/api/status` shows them.

## Instance identity: `serverid` and `serverkey`

The tile and units servers sync with other instances. `serverid` gives an instance a persistent UUID (`server.uuid`) and `serverkey` an RSA key pair, both in the keys directory. The private key signs the instance's sync requests; administrators register its public key on the other instance as an API key. Keep the keys directory on a volume, or the instance gets a new identity on every start.
