# porthmos-update

The updater and release tooling of [Porthmos](https://github.com/Tolmon/porthmos): the release manifest, signatures, digests, download and staged installs (`porthmos-update`), and the tool that packages, signs and verifies release assets (`porthmos-release`). `porthmos-update` depends on no Porthmos crate; `porthmos-release` depends on `porthmos-update` only.

Depend on the library by tag:

```toml
porthmos-update = { git = "https://github.com/Tolmon/porthmos-update", tag = "v0.1.0" }
```

Install the release tool from the same tag:

```sh
cargo install --locked --git https://github.com/Tolmon/porthmos-update --tag v0.1.0 porthmos-release
```

To work on it together with the desktop, run `scripts/link-update.sh <path-to-this-checkout>` in the desktop repository.
