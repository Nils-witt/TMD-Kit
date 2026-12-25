# TMD-Kit (tmd-kit)

<!-- BEGIN TMD SHARED: identical in every TMD repository's CLAUDE.md; change it in all of them at once. -->

## TMD: shared instructions

This section is the same in the CLAUDE.md of every TMD repository: the TMD root (the deployment), `kit/`, `api/`, `frontend/`, `Tiles/`, `address-serv/`, `address-collectors/` and `unitsServe/`. The project's own notes follow it.

### Required skills

- **Go** (any Go coding, review, debugging, troubleshooting or setup task): load `golang-how-to` first, which picks the other Go skills a task needs. Also load these at the start of every Go task, whether or not the task mentions them:
  `golang-code-style`, `golang-naming`, `golang-documentation`, `golang-error-handling`, `golang-safety`, `golang-security`, `golang-testing`, `golang-modernize`, `golang-design-patterns`, `golang-data-structures`, `golang-database`, `golang-troubleshooting`, `golang-continuous-integration`.
  They come from `samber/cc-skills-golang` (`<repo>:<skill>` where a repo vendors them in `.claude/skills/`, pinned by `skills-lock.json`).
- **React / TypeScript** (the SPA in `frontend/`, and the UIs embedded in the tile server, address-serv and the units server under their `frontend/`): load `vercel-react-best-practices` for any React code, and `web-design-guidelines` when building or reviewing UI.
- **Security** (a security review or audit, or a change to auth, tokens, sessions, CORS or proxy trust): load `security-audit`, in addition to `golang-security` for Go.

### The stack

| Directory             | Repository         | What                                                                        |
| --------------------- | ------------------ | --------------------------------------------------------------------------- |
| `./` (TMD)            | TMD                | Deployment: `compose.yaml`, `.env.example`, `docs/` (reverse proxy, backup) |
| `kit/`                | TMD-Kit            | tmd-kit: the Go packages every service shares (`nilswitt.dev/tmd-kit`)      |
| `api/`                | TMD-API            | Universam's API (Go, clean architecture, PostgreSQL)                        |
| `frontend/`           | TMD-SPA            | Universam's SPA (Vite, React 19, TypeScript)                                |
| `Tiles/`              | TMD-Tiles          | tileserve-go: map tiles, geo objects, layers (Go + embedded React UI)       |
| `address-serv/`       | TMD-Address        | Addresses, geo objects, suggestions, collectors (Go + embedded React UI)    |
| `address-collectors/` | address-collectors | Collector executables for address-serv (Go standard library only)           |
| `unitsServe/`         | TMD-Units          | go-unit-mangement: units, FMS status, positions (Go + embedded React UI)    |

Each directory is its own Git repository with its own `main`. The TMD root does not track the others (they show as untracked there), so commit in the repository you changed. How the services depend on each other is in the TMD root's `docs/external/dependencies.md`.

### Working rules

- Commit messages carry no `Co-Authored-By` or other Claude/AI attribution trailers.
- Keep the docs true in the same change: this repository's `CLAUDE.md` (and any nested `CLAUDE.md`), `README.md`, `docs/` and the API spec it serves. A new or renamed environment variable, port or service URL also goes into the TMD root's `compose.yaml`, `.env.example` and `docs/`. A changed public path or header also goes into this repository's reverse-proxy guide and the TMD root's (`docs/external/reverse-proxy.md`).
- Contracts between repositories: when you change one side, check the other.
  - Service discovery (`servicebus`, RabbitMQ topic exchange `tmd.services`), OIDC back-channel logouts (`logoutbus`, fanout exchange `oidc.logout`) and user events (`userbus`, fanout exchange `tmd.users`) live in tmd-kit, whose contract tests pin their wire formats. Services that have not adopted tmd-kit yet keep their own copies of servicebus and logoutbus: those must stay compatible with tmd-kit's.
  - Static API and MCP tokens (`tmd_<service>_<kind>_…`), their tables and routes come from tmd-kit `tokens`.
  - The SPA calls the API, address-serv (`/api/suggest/*`) and the tile server directly.
  - Collectors implement address-serv's `docs/collectors/contract.md`.
- Comments explain why. Don't restate names.
- Before reporting work as done, run the repository's lint and tests (commands below). Tests that need PostgreSQL, Redis or RabbitMQ are skipped without their environment variable (in the API, without Docker, which they start containers in). Say so when they did not run.

<!-- END TMD SHARED -->

## Project notes

- tmd-kit is a library (`nilswitt.dev/tmd-kit`): no binaries, no Docker image. Each package's doc comment says what it is for; `docs/` (docsify, published with GitHub Pages) documents them for the services' authors.
- **Wire formats are contracts.** `servicebus` (`tmd.services`), `logoutbus` (`oidc.logout`) and `userbus` (`tmd.users`) are spoken by services that upgrade at different times. Their `contract_test.go` files pin the bytes with golden messages (the servicebus MACs and sealed token were computed outside Go). Never edit a golden value to make a test pass: a change older services can't read needs a new schema version, which every service must learn to read before any service sends it. `logout.ID` is part of the contract too.
- **Token tables are a contract with every service's database.** `tokens/migrations` is applied by `tokens.Migrate` with its own goose table (`tmd_kit_tokens_goose_db_version`). Released migrations are never edited: add a new one. The token format (`tmd_<service>_<kind>_<43 base62>`) is also matched by `.gitleaks.toml` and the GitHub secret-scanning pattern in `docs/user/tokens.md`; keep them in step.
- **The replica log is a contract between cloud and caches.** `replica`'s payload and `offlinepass`'s claims (and `replica`'s signed list of instances) are pinned by their `TestContract_*` tests; a change needs a new payload version. The log tables (`replica/migrations`, applied by `replica.Setup`) use their own goose table (`tmd_kit_replica_goose_db_version`), and released migrations are never edited.
- `screentoken`'s claims are a contract between the API and the tile server, pinned by `TestContract_TokenFormat`.
- Services adopt a new kit version with `go get nilswitt.dev/tmd-kit@vX.Y.Z`. A breaking API change needs a new minor version while kit is v0 and a note in the release; check every service that uses the package.
- `internal/fanout` holds the RabbitMQ connection handling of logoutbus and userbus; `tokens/internal/tokendb` the SQL both token tables share.
- Lint uses the shared strict TMD config in `.golangci.yaml`; don't change it here alone.

## Commands

```sh
make lint test        # before finishing; `make check` adds govulncheck
make hooks            # enable the pre-commit hook (.githooks/pre-commit)
make cover            # coverage profile (report only)
./actions.sh          # the CI workflow's jobs, locally; never releases (-l lists them)
```

The RabbitMQ and PostgreSQL tests start containers with testcontainers and are skipped without Docker or with `-short` (as the pre-commit hook runs them). `TEST_AMQP_URL` and `TEST_POSTGRES_URL` point them at running servers instead; `TEST_POSTGRES_URL`'s database is wiped. Say so when they did not run.
