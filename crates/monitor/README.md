# porthmos-monitor

Builds the shell scripts that read a server's health, services, listening ports, logs, checks and Docker containers, and parses their output. It runs nothing itself: the caller sends the scripts over SSH or any other transport.

Server text is treated as hostile: output sizes and line lengths are capped and text that hides or reorders itself is detected.

## Minimum Rust version

1.89

## License

MIT OR Apache-2.0, at your option: see the `LICENSE-MIT` and `LICENSE-APACHE` files.
