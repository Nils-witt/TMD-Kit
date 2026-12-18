# Releasing

Tag the commit `vX.Y.Z` and push the tag. Go fetches the module from the tag, and the release workflow publishes the release notes. Services then update with:

```sh
go get nilswitt.dev/tmd-kit@vX.Y.Z
```

While the kit is v0, a breaking API change needs a new minor version and a note in the release. Check every service that uses the changed package.
