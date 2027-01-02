# Read-only caches

A cache is a second instance of the stack, for example in a vehicle, that holds a read-only copy of the data and stays usable without a connection. `replica` keeps its databases in sync, `offlinepass` signs its users in while the OpenID provider cannot be reached, and `oidcauth`'s `CacheDir` lets its services start then.

## Keeping a database in sync: `replica`

The cloud's instance of a service is the **source**, the only writer. Triggers record each change of the replicated tables; `Source` puts them, in order, into a log of signed batches. A cache applies the log with `Follower`. It loads a snapshot first when it is new, when it was away for longer than the retention (30 days), or when the source started a new epoch.

Caches keep the signed batches and serve them with the same handler. When the source cannot be reached, a cache asks its peers and takes what it misses from the one that is furthest ahead. The signature is the source's, so a peer can withhold data but not change it.

```go
store, err := replica.Setup(ctx, pool, replica.SetupOptions{
    Service: "units", Role: replica.RoleSource, Schema: latestMigration,
    Tables: replica.Tables{
        Replicated: []replica.Table{{Name: "units"}, {Name: "audit_logs", OmitColumn: "entity", OmitValues: []string{"secret"}}},
        Local:      []string{"sessions", "api_tokens"},
    },
})
```

| Step | Source | Cache |
|---|---|---|
| After the migrations, before any write | `Setup` with `RoleSource` | `Setup` with `RoleCache` |
| In the background | `Source.Run` | `Follower.Run` |
| Outside the service's own authentication and request timeout | `NewHandler` | `NewHandler` |

What to know:

- **Every table must be listed** as replicated or local; `Setup` fails otherwise. Replicated tables need a primary key. A table with secrets or personal data that must not leave the cloud belongs in `Local`, and an audit log that repeats its values needs `OmitColumn`.
- **Triggers and foreign keys do not run on a cache.** Notify listeners in `FollowerOptions.OnApplied`, or in `OnCommitted` when they are in the same process. A foreign key into a local table may point nowhere.
- **The same schema on both sides.** Instances with a different `Schema` or table list do not exchange data (`ErrSchema`): the cache keeps serving what it has until it is updated. Each change of either starts a new epoch, so every cache loads a snapshot after a migration.
- **After a restore** of the source, restart the service. Caches notice that the log changed. Call `Store.NewEpoch` when data was changed while the triggers were off.
- **A JSON `null`** in a `json` or `jsonb` column arrives as an SQL `NULL`.
- **Space.** The source keeps up to two snapshots and the log, a cache one snapshot and the log, next to the data.

Instances sign their requests with their `serverkey`, as `NewClient` does, and `HandlerOptions.PublicKey` decides who is let in. Whoever is can read every replicated row. A cache takes the source's public key from its own configuration.

The database role of a cache needs one grant, by a superuser (PostgreSQL 15 or later):

```sql
GRANT SET ON PARAMETER session_replication_role TO units;
```

A service without a role calls `replica.Disable` on every startup, so switching replication off leaves no triggers behind.

Files (attachments, tiles) are not part of the log, only their SHA-256 digests in the rows. With `HandlerOptions.Files` an instance serves them, and `Client.Download` gets one from the source or any peer: it resumes, and checks the digest at the end.

## A service of the stack: `instance`

The API uses `replica` directly, as it keeps the list of instances. Every other service uses `instance`, which wires it from the shared variables (`instance.Config`):

| Variable | Role | Meaning |
|---|---|---|
| `INSTANCE_ROLE` | | empty, `cloud` or `cache` |
| `INSTANCE_KEYS_DIR` | both | The API's `KEYS_DIR`, mounted read-only |
| `INSTANCE_API_URL` | both | The API of the same stack, e.g. `http://api:8080` |
| `CLOUD_URL` | cache | The origin of this service at the cloud |
| `CLOUD_SERVER_ID`, `CLOUD_PUBLIC_KEY_FILE` | cache | What the cloud's API logs at startup; the same for all services |
| `REPLICA_ALLOW_HTTP` | cache | Follow `http://` URLs, for development |

```go
node, err := instance.Open(ctx, pool, cfg.Instance, instance.Options{
    Service: "units", Schema: latestMigration, Tables: tables,
    URL: func(in *replica.Instance) string { return in.UnitsURL },
})
go node.Run(ctx)
mux.Handle(instance.Path+"/", node.Handler()) // nil without a role
```

- **One identity per stack.** The services sign with the API's key, so an admin registers a vehicle once. It also means that each of them could issue offline passes: run them on the same host or in the same trust zone as the API. The API has to start first, as only it creates the key.
- **The list of caches** comes from the API: with `HandlerOptions.Directory` its handler answers `GET /instances`, signed, and only to its own stack. While the API does not answer, the last list is used for 10 minutes. After that a source lets no cache in, and a cache asks the cloud only.
- **Writes.** Put `RefuseWrites` before the routes of a cache. It answers 403 with the problem type `urn:universam:problem:read-only-instance`.
- **Timeouts.** `Node.Handler` lifts the server's read and write timeouts for its requests, which wait up to 30 s for changes. Register it outside middleware with a timeout of its own, and outside compression.
- **Offline passes.** A service whose users sign in at the cache directly puts `NewTokenVerifier` in front of its `oidcauth.Verifier`. Without a list of users of its own, it asks the API of its stack (`GET /auth/me`, at most once a minute per pass) whether the holder may still sign in. While the API does not answer, a pass it accepted stays valid for 10 minutes.
- **Monitoring.** `Node.StatusFields` fits `health.Status.With`.

## Signing in without the provider: `offlinepass`

Access tokens cannot be renewed offline. While online, a client therefore gets an offline pass from the cloud's API: a JWT signed with the API's `serverkey`, valid for 24 hours (`DefaultTTL`).

- The cloud issues it with `Issuer.Issue`, only for the principal of an access token, and never accepts one.
- A cache puts `offlinepass.Verifier` in front of its `oidcauth.Verifier` as `auth.Options.OIDC`. The principal is always `ReadOnly`.
- A pass carries when its access token was issued (`oidc_iat`), and a logout revokes it by that time. Otherwise a pass issued just before the logout reached the cloud would survive it. Passes of a cloud before this claim count from when they were issued themselves.
- `Options.Refuse` is required and must refuse users who were disabled. Together with the back-channel logouts it is the only way to end a pass early, and works once the cache has synced the change.
