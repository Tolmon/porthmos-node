# porthmos-update

The updater and release tooling of [Porthmos](https://github.com/Tolmon/porthmos): the release manifest, signatures, digests, download and staged installs (`porthmos-update`), and the tool that packages, signs and verifies release assets (`porthmos-release`). `porthmos-update` depends on no Porthmos crate; `porthmos-release` depends on `porthmos-update` only.

## The manifest

A release is announced by `latest.json`, signed in `latest.json.sig`. Besides the version and the artifacts it names its `product`, its `channel` and the time it `expires`. The updater refuses a manifest made for another product or channel, or one that has expired, so a feed has to be published again before then. `porthmos-release manifest` takes the channel from the version and sets the expiry 365 days after `--released`; `--valid-days` changes that.

## Use

Depend on the library by tag:

```toml
porthmos-update = { git = "https://github.com/Tolmon/porthmos-update", tag = "v0.1.0" }
```

Install the release tool from the same tag:

```sh
cargo install --locked --git https://github.com/Tolmon/porthmos-update --tag v0.1.0 porthmos-release
```

To work on it together with the desktop, run `scripts/link-update.sh <path-to-this-checkout>` in the desktop repository.
