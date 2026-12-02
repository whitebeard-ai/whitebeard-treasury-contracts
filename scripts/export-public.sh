#!/bin/sh
# Assembles the public repository (https://github.com/whitebeard-ai/whitebeard-treasury-contracts) from this
# folder: the sources, tests, scripts, documents and configuration, the three submodules at their pinned
# commits, and the code-hash record, as ONE fresh commit with no history. Never a clone of the private
# repository: its history carries internal notes. Pushing is a separate, deliberate step printed at the end.
#
# Usage, from the repository root, on the commit to publish (after `forge build` and `npm run contracts:abi`):
#   sh contracts/scripts/export-public.sh <tag> <output-dir>
set -eu
TAG="${1:?tag, e.g. contracts-audit-rc67}"; OUT="${2:?empty output directory}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; SRC="$ROOT/contracts"
[ -e "$OUT" ] && [ -n "$(ls -A "$OUT")" ] && { echo "$OUT is not empty"; exit 1; }
mkdir -p "$OUT"
# Everything tracked under contracts/ except the submodules (added below at their pinned commits), copied from git so
# untracked files (.env, out/, cache/) can never come along. The legacy broker contracts under legacy/ come along:
# out of scope, not part of the stack, but the hand-over rehearsal test deploys one to act on it.
(cd "$ROOT" && git archive --format=tar "HEAD:contracts") | tar -x -C "$OUT"
rm -rf "$OUT/lib"
cp "$ROOT/packages/protocol/src/abi/code-hashes.json" "$OUT/code-hashes.json"
cd "$OUT"
git init -q -b main
# Submodules at the exact commits this repository pins.
for m in forge-std openzeppelin-contracts webauthn-sol; do
  url=$(cd "$ROOT" && git config -f .gitmodules "submodule.contracts/lib/$m.url")
  sha=$(cd "$ROOT" && git rev-parse "HEAD:contracts/lib/$m")
  git clone -q "$url" "lib/$m"
  (cd "lib/$m" && git checkout -q "$sha" && git submodule update -q --init --recursive)
  git submodule add -q "$url" "lib/$m"
  git add "lib/$m"
done
git add -A
git -c user.name=WhiteBeard -c user.email=info@whitebeard.ai commit -q -m "WhiteBeard treasury contracts, $TAG"
git -c user.name=WhiteBeard -c user.email=info@whitebeard.ai tag -a "$TAG" -m "$TAG"
echo "exported to $OUT at tag $TAG:"
git log --oneline -1; git submodule status
echo "Review the tree, then push by hand:"
echo "  cd $OUT && git remote add origin https://github.com/whitebeard-ai/whitebeard-treasury-contracts.git && git push -u origin main --tags"
