# npm distribution for the Twigpine CLI

The package is built from this directory. The full description, publishing
rules and one-time setup are in [`docs/NPM_PACKAGING.md`](../docs/NPM_PACKAGING.md).

```text
cli/                   @twigpine/cli   the package: launchers + manifest; the
                                       release job adds one payload per platform
```

## `@twigpine/cli`

One package, the layout Zero and esbuild use: a wrapper whose launchers run the
program from a per-platform payload, published as versions of the same
package (`X.Y.Z-<platform>-<arch>`) and pinned through `npm:` aliases. No
install script. macOS and Linux (arm64, x64) and Windows (x64, also used on
Windows on ARM).

`scripts/npm/build-platform-packages.mjs` builds the payloads and wrapper from
the release archives, `scripts/npm/publish-packages.sh` publishes them, and
`scripts/npm/test-npm-packages.sh` tests both and the launchers. The
`npm-publish-cli` job in `.github/workflows/release.yml` runs them on every
release. The `version` in `cli/package.json` is a placeholder; the release
version comes from the tag.

## `@gitlawb/gl` (retired)

The package before the rename. Its last version is 0.9.0, published as a
bridge alongside the first `@twigpine/cli`; every version is deprecated with a
pointer to `@twigpine/cli`, and its sources and release job are gone. The old
versions stay on the registry so existing installs keep working.
