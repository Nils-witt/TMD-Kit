# Dependencies

The kit needs nothing to build but Go 1.27. The services that use it bring the servers its packages talk to.

| Component | Used by | What for |
|---|---|---|
| RabbitMQ | `servicebus`, `logoutbus`, `userbus` | Service discovery and token hand-over (`tmd.services`), sharing back-channel logouts (`oidc.logout`) and user events (`tmd.users`) |
| PostgreSQL | `tokens` | The tables of the static API and MCP tokens, in each service's own database |
| OpenID provider (Authentik) | `oidcauth`, `logout` | Discovery, the JWKS of each issuer, back-channel logout tokens |

## RabbitMQ

Every exchange is durable and declared by the packages themselves, so the broker needs only a user and a virtual host the services share.

| Exchange | Type | Queues |
|---|---|---|
| `tmd.services` | topic | Each instance's own exclusive queue for announcements and discovery (`announce.<service>`, `discover.<service>`), and one durable queue per service, `tmd.services.token.<service>`, for its token requests (`token.<service>`) |
| `oidc.logout` | fanout | One durable queue per service, `oidc.logout.<service>`, shared by its instances |
| `tmd.users` | fanout | One durable queue per service, `tmd.users.<service>`, shared by its instances |

Because the per-service queues are durable, a service that was down receives the logouts and user events published meanwhile once it is back.

Broker access alone is not trusted on `tmd.services`: messages are signed with the secret the services share, see [Message buses](../user/buses.md#service-discovery-servicebus).

## PostgreSQL

`tokens.Migrate` creates the token tables in the service's database with its own goose version table, `tmd_kit_tokens_goose_db_version`, so it never mixes with the service's migrations. Run it after the service's own migrations.

## OpenID provider

`oidcauth.New` discovers each issuer (the provider's, the trusted and the read-only ones) at startup, bounded by `OIDC_DISCOVERY_TIMEOUT`, and fetches its JWKS. The service fails to start when an issuer can't be reached. Providers such as Authentik give each application its own issuer and signing key, so issuers tell applications apart.
