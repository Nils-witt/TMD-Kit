# TMD-Kit

`nilswitt.dev/tmd-kit`: the Go packages every TMD service shares, so service discovery, sign-outs, tokens, health endpoints and logging work the same in the API, the tile server, the address server and the units server.

**Documentation: <https://nils-witt.github.io/TMD-Kit/>** (the source is in [`docs/`](docs/README.md)). It covers the packages, the components they talk to, the shared environment variables, the contracts between services and development.

## Quick start

```sh
go get nilswitt.dev/tmd-kit@latest
```

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

GPL-3.0, see `LICENSE` and `COPYING`.
