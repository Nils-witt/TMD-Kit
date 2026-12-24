# Message buses

The services talk to each other over one RabbitMQ broker through three exchanges. Their wire formats are pinned by contract tests (`*/contract_test.go`), so services on different kit versions keep understanding each other.

## Service discovery: `servicebus`

The services announce themselves and hand each other API tokens, so nobody copies URLs and tokens between their settings. Every message goes through the durable topic exchange `tmd.services`:

| Routing key | Message |
|---|---|
| `announce.<service>` | A service's `Announcement`: at start, every announce interval and when asked by a discover |
| `discover.<service>` | Asks the instances of `<service>` to announce now |
| `token.<service>` | A `TokenRequest`, answered on the AMQP reply-to with a `TokenReply` holding a fresh API token of `<service>` |

Broker access alone is not trusted. Every message is signed with the secret the services share (an HMAC over type, time, nonce and body, the secret at least 32 bytes). A receiver drops messages it can't verify, of an unknown `schema_version`, or older than five minutes (`MaxSkew`), so keep the services' clocks in sync. The token in a reply is sealed with AES-GCM, with a key derived from the secret and the request's nonce, so it never crosses the broker readable.

## Sign-outs: `logout` and `logoutbus`

Every service publishes the back-channel logouts it receives to the durable fanout exchange `oidc.logout`, and consumes them from its own durable queue, `oidc.logout.<service>`. The instances of a service share its queue, so each logout is handled once per service, and they learn of a logout another instance handled from their shared database.

A message is JSON with `schema_version` 1 and type `oidc.backchannel_logout`. Fields may be added; removing or changing one needs a new `schema_version`, and consumers reject versions they don't know.

## User events: `userbus`

The API, whose LDAP sync is the source of truth for users, publishes changes of users to the durable fanout exchange `tmd.users`. Each service consumes them from its own durable queue, `tmd.users.<service>`. Today the only event is `user.disabled`:

```json
{"type":"user.disabled","sub":"<entryUUID>","at":"2026-12-07T12:00:00Z"}
```

`userbus.RevokeTokens` is the handler that revokes the disabled user's static tokens. `userbus.DisableUsers` wraps it in a service that finds the users of [client certificates](auth.md#client-certificates-proxyauth) in its own list: the user is disabled there too, until they sign in with a token issued after the event. Consumers ignore event types they don't know, so new types can be added without a new version.
