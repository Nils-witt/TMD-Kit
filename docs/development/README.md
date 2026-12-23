# Development

```sh
make hooks        # enable the pre-commit hook
make lint test    # golangci-lint and the tests (Docker for the broker and database tests)
make check        # lint, govulncheck and tests, as CI runs them
make cover        # coverage profile (report only)
./actions.sh      # the CI workflow's jobs, locally (./actions.sh -l lists them)
```

The RabbitMQ and PostgreSQL tests start containers with testcontainers. They are skipped without Docker or with `-short`, as the pre-commit hook runs them. `TEST_AMQP_URL` and `TEST_POSTGRES_URL` point the tests at running servers instead; the database behind `TEST_POSTGRES_URL` is wiped.

Lint uses the strict configuration shared by the TMD repositories, `.golangci.yaml`; change it in every repository together.

## Contract tests

`servicebus`, `logoutbus` and `userbus` have `contract_test.go` files that pin the bytes on the wire with golden messages (the servicebus MACs and sealed token were computed outside Go). Never edit a golden value to make a test pass: a change older services can't read needs a new schema version, which every service must learn before any sends it.

## Layout

- One directory per package, as listed in the [overview](../README.md#packages).
- `internal/fanout`: the RabbitMQ connection handling of `logoutbus` and `userbus`.
- `tokens/internal/tokendb`: the SQL both token tables share.
- `replica/migrations`: the goose migrations of the change log, with the trigger function.
- `tokens/migrations`: the goose migrations of the token tables.

## CI

CI compares the shared section of `CLAUDE.md` with the TMD root's copy. The TMD repository is private, so the check reads it with the Actions secret `TMD_ROOT_TOKEN`, a fine-grained token that can only read Nils-witt/TMD's contents.
