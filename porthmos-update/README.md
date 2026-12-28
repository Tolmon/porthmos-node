# porthmos-update

Self-update for a program that ships as one executable. A release is announced by `latest.json`, signed with Ed25519 in `latest.json.sig`. The crate

1. fetches both over HTTPS with size limits, and checks the signature against the keys you trust before reading the manifest;
2. refuses a manifest signed for another product or channel, or one that has expired;
3. downloads the build for the running target, checks its size and SHA-256, unpacks it and runs `--version` on it;
4. swaps it in place of the running program and keeps the previous copy as `<program>.old`.

It leaves alone programs that a package manager or `cargo install` looks after.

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

MIT
