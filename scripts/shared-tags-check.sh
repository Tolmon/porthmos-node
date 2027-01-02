#!/usr/bin/env bash
# Until the desktop takes the shared crates from this repository, it still builds them from the old ones.
# Fails unless what its development branch pins there is in this repository's history (nothing released in
# an old repository is missing here) and the wire fixtures of that porthmos-api are unchanged here.
# Needs the full history.
# Usage: shared-tags-check.sh [desktop Cargo.lock]   (fetched when not given)
set -euo pipefail

desktop=${1:-}
if test -z "$desktop"; then
  desktop=$(mktemp)
  trap 'rm -f "$desktop"' EXIT
  curl -fsSL --retry 3 -o "$desktop" https://raw.githubusercontent.com/Tolmon/porthmos/development/Cargo.lock
fi
desktop=$(realpath "$desktop")
cd "$(dirname "$0")/.."

# "repository commit", once per source
pins=$(sed -nE 's,^source = "git\+https://github\.com/Tolmon/(porthmos-(common|monitor|update))(\.git)?\?[^#"]*#([0-9a-f]+)"$,\1 \4,p' "$desktop" | sort -u)
if test -z "$pins"; then
  # nothing read is a broken check, not agreement, unless the desktop has moved over
  grep -q '^source = "git+https://github.com/Tolmon/porthmos-node' "$desktop" ||
    { echo "no Tolmon libraries found in the desktop's lock file"; exit 1; }
  echo "the desktop builds from this repository now: this check can go"
  exit 0
fi

failed=0
while read -r repo commit; do
  if ! git merge-base --is-ancestor "$commit" HEAD 2>/dev/null; then
    echo "The desktop builds $repo at $commit, which this repository does not have. Bring that change over."
    failed=1
  elif test "$repo" = porthmos-common &&
    ! git diff --exit-code --no-renames --diff-filter=MD "$commit:porthmos-api/fixtures" HEAD:crates/api/fixtures; then
    echo "A wire fixture the desktop builds with was changed or removed. Add a new API version."
    failed=1
  fi
done <<<"$pins"
test "$failed" = 0 || exit 1
echo "this repository has everything the desktop's development branch builds from the old ones"
