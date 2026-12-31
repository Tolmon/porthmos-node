#!/usr/bin/env bash
# The release .deb of one target, built so that the same commit gives the same bytes again:
#   scripts/release-build.sh TARGET OUTPUT.deb
# The C compiler and linker come from the machine: build on Ubuntu 22.04, as release.yml does, to match a release.
set -euo pipefail
cd "$(dirname "$0")/.."

# a moving "stable" would change the binaries of an old tag
export RUSTUP_TOOLCHAIN=1.101.0
rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal
# the dates inside the .deb
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
# panic messages and SQLite's asserts carry source paths, which differ between machines
cargo_home=${CARGO_HOME:-$HOME/.cargo}
export RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$PWD=/src"
export CFLAGS="-ffile-prefix-map=$cargo_home=/cargo -ffile-prefix-map=$PWD=/src"

cargo deb --locked -p porthmos-node --target "$1" --output "$2"
