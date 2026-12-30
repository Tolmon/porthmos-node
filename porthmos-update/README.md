# porthmos-update

Self-update for a program that ships as one executable. A release is announced by `latest.json`, signed with Ed25519 in `latest.json.sig`. The crate

1. fetches both over HTTPS with size limits, and checks the signature against the keys you trust before reading the manifest;
2. refuses a manifest signed for another product or channel, or one that has expired;
3. downloads the build for the running target, checks its size and SHA-256, unpacks it and runs `--version` on it;
4. swaps it in place of the running program and keeps the previous copy as `<program>.old`.

It leaves alone programs that a package manager or `cargo install` looks after.

## Use

Give the crate your product, your public key and where your feed is:

```rust,ignore
const APP: Product = Product::new("myapp", "myapp"); // manifest id, executable name

let trusted = vec![parse_public_key(PUBLIC_KEY)?];
let channel = Channel::of(&current);
let url = format!("https://example.com/releases/{}/latest.json", feed_release(APP, channel));
let checker = Checker::new(&url, trusted, APP.id(), channel.id(), running_target(), "myapp/1.3.0")?;

if let Outcome::Available(update) = checker.check(&current).await? {
    let stager = Stager::new(APP, data_dir.join("updates"), "myapp/1.3.0")?;
    stager.stage(&update, &cancel, &mut |_done, _total| {}).await?;
}

// later, for example when the program exits
let dir = UpdateDir::for_product(data_dir.join("updates"), APP);
if let Some(staged) = find_staged(&dir, &current) {
    install(&dir, &staged, &std::env::current_exe()?, Duration::from_secs(5))?;
}
```

The program must print `myapp <version>` for `--version`: a download that does not is rejected. Versions tagged `-dev` or `-dev.N` form the preview channel.

Features: `http` (default) brings `Checker` and `Stager` on reqwest and tokio; without it, fetch the files yourself and use `Expected::check` and `stage_archive`. `pinned` downloads another program at a version and checksum fixed in your source.

The whole flow, compiled: [`examples/self_update.rs`](https://github.com/Tolmon/porthmos-update/blob/main/porthmos-update/examples/self_update.rs).

## The manifest

```json
{
  "version": "1.4.0",
  "released": "2026-01-10T12:00:00Z",
  "notes": "What changed",
  "product": "myapp",
  "channel": "stable",
  "expires": "2027-01-10T12:00:00Z",
  "targets": {
    "x86_64-unknown-linux-gnu": {
      "url": "https://example.com/myapp-1.4.0-x86_64-unknown-linux-gnu.tar.gz",
      "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "size": 4821337
    }
  }
}
```

Publish a feed again before it expires.

## License

MIT OR Apache-2.0, at your option: see the `LICENSE-MIT` and `LICENSE-APACHE` files. Versions released earlier under MIT alone stay MIT; the dual licence covers new versions.
