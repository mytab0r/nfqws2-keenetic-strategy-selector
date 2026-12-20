#!/bin/sh
# Publish one built Rust feed version into the personal opkg feed.
# Layout: mipsel-3.4_kn (the feed the router uses), stable/ and dev/ (panel channels).
# Usage: sh scripts/publish-rust-feed.sh <version> [feed-checkout]
set -eu
version=${1:?usage: publish-rust-feed.sh VERSION [feed-checkout]}
root=$(cd "$(dirname "$0")/.." && pwd)
src="$root/dist/rust-feeds/mipsel-3.4_kn/$version"
feed=${2:-/tmp/feed}
[ -d "$src" ] || { echo "no build for $version: $src" >&2; exit 2; }
[ -d "$feed/.git" ] || { echo "feed checkout missing: $feed" >&2; exit 2; }

for dest in mipsel-3.4_kn stable/mipsel-3.4_kn dev/mipsel-3.4_kn; do
    dir="$feed/$dest"
    mkdir -p "$dir"
    cp "$src"/*.ipk "$dir/"
    cp "$src/Packages" "$src/Packages.gz" "$dir/"
done
cd "$feed"
git add -A
if git diff --cached --quiet; then
    echo "$version already published"
    exit 0
fi
git commit -q -m "feed: $version"
git push -q origin gh-pages
echo "published $version to root, stable/ and dev/"
