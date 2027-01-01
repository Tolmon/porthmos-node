#!/usr/bin/env bash
# Fails unless every Tolmon library the Node builds with is the one the desktop's development branch builds with:
# one copy, same tag, same commit. Reads both lock files, so libraries pulled in by other libraries count too.
# Usage: shared-tags-check.sh [desktop Cargo.lock [Node Cargo.lock]]   (the desktop's is fetched when not given)
set -euo pipefail

node_lock=${2:-$(dirname "$0")/../Cargo.lock}
desktop=${1:-}
if test -z "$desktop"; then
  desktop=$(mktemp)
  trap 'rm -f "$desktop"' EXIT
  curl -fsSL --retry 3 -o "$desktop" https://raw.githubusercontent.com/Tolmon/porthmos/development/Cargo.lock
fi

# "repository tag=v1.2.3#commit", once per source
sources() { sed -nE 's,^source = "git\+https://github\.com/Tolmon/([^?#."]+)(\.git)?\?([^"]+)"$,\1 \3,p' "$1" | sort -u; }

ours=$(sources "$node_lock")
theirs=$(sources "$desktop")
# nothing read is a broken check, not agreement
test -n "$ours" && test -n "$theirs" || { echo "no Tolmon libraries found in a lock file"; exit 1; }

failed=0
for repo in $(cut -d' ' -f1 <<<"$ours" | uniq); do
  node=$(awk -v r="$repo" '$1 == r {print $2}' <<<"$ours" | paste -sd' ')
  app=$(awk -v r="$repo" '$1 == r {print $2}' <<<"$theirs" | paste -sd' ')
  # the desktop not using a library is no disagreement; two copies in the Node always are
  if [[ $node == *' '* ]] || { test -n "$app" && test "$node" != "$app"; }; then
    echo "$repo differs. Node: $node. Desktop development: ${app:-not used}."
    failed=1
  fi
done
if test "$failed" = 1; then
  echo "Pin the desktop's tags in Cargo.toml and update Cargo.lock, so that both build one version of each library."
  exit 1
fi
echo "shared libraries match the desktop's development branch"
