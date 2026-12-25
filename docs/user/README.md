# Getting started

Add the module to a service:

```sh
go get nilswitt.dev/tmd-kit@latest
```

A TMD service uses the kit in this order:

1. **Configuration.** Embed `logging.Config`, `oidcauth.Config` and, for client certificates, `proxyauth.Config` in the service's caarlos0/env `Config`, so the variable names match every other service ([Environment variables](../configuration/environment.md)).
2. **Healthcheck subcommand.** Before anything else in `main`, answer the container's healthcheck:

   ```go
   if len(os.Args) > 1 && os.Args[1] == health.CommandName {
       os.Exit(health.Command(os.Stderr, "HTTP_ADDR", ":8080"))
   }
   ```

3. **Logging.** `log := logging.New(os.Stdout, cfg.Logging)`, and `logging.WithRequestID` in the request middleware. Then `configlog.Log[config.Config](log, nil)`, which logs the configuration the service starts with ([Startup configuration](runtime.md#startup-configuration-configlog)).
4. **Database.** Run the service's own migrations, then `tokens.Migrate`.
5. **Auth.** Build an `oidcauth.Verifier`, the token services and the logout service, then mount `auth.Middleware` before `tokenhttp.Register` and the service's own routes ([Authentication](auth.md), [Static API and MCP tokens](tokens.md)).
6. **Buses.** Start `servicebus`, `logoutbus` and `userbus` on the shared broker ([Message buses](buses.md)).
7. **Health.** `health.Register` with a `Readiness` holding the service's checks and a `Status` from `buildinfo.Get()` ([Health, logging and build info](runtime.md)).

Each package's doc comment on [pkg.go.dev](https://pkg.go.dev/nilswitt.dev/tmd-kit) has the details of its API.

## Contracts between services

The services upgrade at different times, so some of what the kit does is a contract every version has to keep:

- **Wire formats.** The messages of `tmd.services`, `oidc.logout` and `tmd.users` are pinned by contract tests (`*/contract_test.go`) with golden messages. A change an older service can't read needs a new schema version, which every service must learn to read before any service sends it.
- **The replica log and offline passes.** Source and caches are updated at different times: `TestContract_*` in `replica` and `offlinepass` pin the formats. The migrations in `replica/migrations` run in every service's database, and released ones are never edited.
- **Screen tokens.** The API signs them and the tile server reads them: `TestContract_TokenFormat` in `screentoken` pins the claims.
- **Token tables.** The migrations in `tokens/migrations` run in every service's database. Released migrations are never edited.
- **Token format.** `tmd_<service>_<kind>_<secret>`, matched by secret scanners ([Static API and MCP tokens](tokens.md#token-format)).
