#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "Usage: sh scripts/package-release.sh NEW_OUTPUT_DIRECTORY" >&2
  exit 2
fi

root=$(git rev-parse --show-toplevel)
cd "$root"
if [ -n "$(git status --porcelain)" ]; then
  echo "Commit release changes before packaging." >&2
  exit 1
fi

version=$(node -p 'require("./package.json").version')
revision=$(git rev-parse HEAD)
case "$1" in
  /*) output=$1 ;;
  *) output=$root/$1 ;;
esac
mkdir "$output"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM

bundle="canary-deploy-$version"
git archive --format=tar.gz --prefix="$bundle/" -o "$output/$bundle.tar.gz" "$revision"
tar -xzf "$output/$bundle.tar.gz" -C "$stage"
(
  cd "$stage/$bundle"
  node scripts/release-manifest.js . --source "$revision"
  npm pack --cache "$stage/cache" --pack-destination "$output" --quiet
)
(
  cd "$output"
  printf 'version=%s\nsource=%s\n' "$version" "$revision" > RELEASE
  node "$root/scripts/sbom.js" service "canary-assurance-$version.tgz" --source "$revision" --out "canary-assurance-$version.cdx.json"
  sha256sum "canary-assurance-$version.tgz" "$bundle.tar.gz" "canary-assurance-$version.cdx.json" RELEASE > SHA256SUMS
  sha256sum -c SHA256SUMS
)
