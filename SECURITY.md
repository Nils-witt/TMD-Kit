# Security Policy

## Supported versions

Fixes go into the latest release only, and the services then update to it.

| Version | Supported |
| --- | --- |
| Latest `v0.x` release | Yes |
| Older releases | No |
| `main` | Best effort (not a release) |

## Reporting a vulnerability

Report it privately. Don't open a public issue, pull request or discussion.

1. Open the repository's [Security tab](https://github.com/Nils-witt/TMD-Kit/security) and choose **Report a vulnerability**. This is [GitHub's private vulnerability reporting](https://github.com/Nils-witt/TMD-Kit/security/advisories/new).
2. Describe:
   - the affected version or commit
   - the kit version and, if you found it through a service, that service and its version
   - the steps to reproduce it
   - what an attacker gains
3. A proof of concept helps. Test only against your own deployment, never against someone else's instance or data.

You can expect:

- An acknowledgement within 7 days.
- An assessment, and either a fix plan or the reason it is not treated as a vulnerability.
- Updates in the advisory until it is resolved.
- A fix released as a new version, then the advisory published. You are credited in it unless you ask not to be.

Please keep the report confidential until the advisory is published.

## Scope

In scope is this repository, the Go module `nilswitt.dev/tmd-kit`. That includes, for example:

- token validation in `oidcauth` and `auth`: accepting a token from the wrong issuer or audience, read-only issuers writing, MCP tokens outside `/mcp`
- static API and MCP tokens (`tokens`): guessing, forging or reusing a token, scopes, revocation
- `servicebus`, `logoutbus` and `userbus`: forging or replaying a signed message, reading a sealed token, a logout or user event that fails to revoke
- `serverkey`, `health` and `logging`: key handling, or secrets leaking into probes or logs

Out of scope:

- Issues that need a misconfigured deployment, such as a RabbitMQ shared secret that is weak or known to others.
- Vulnerabilities in dependencies without a way to reach them through the kit. Dependabot and `govulncheck` cover those.
- How a service uses the kit, unless the kit's API invites the mistake. Report those to the service's repository.
- The rest of the TMD stack: the services that use the kit, which have their own repositories: TMD-API, TMD-SPA, TMD-Tiles, TMD-Address, address-collectors and TMD-Units. Report to the repository concerned. If you are unsure which one, report here.
