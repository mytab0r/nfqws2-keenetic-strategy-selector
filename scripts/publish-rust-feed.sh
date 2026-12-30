#!/bin/sh
# Publish one built Rust feed version into the personal opkg feed.
# Layout: mipsel-3.4_kn (the feed the router uses), stable/ and dev/ (panel channels).
# Usage: sh scripts/publish-rust-feed.sh <version> <channel: dev|stable> [feed-checkout]
set -eu

version=${1:?usage: publish-rust-feed.sh VERSION <dev|stable> [feed-checkout]}
channel=${2:?usage: publish-rust-feed.sh VERSION <dev|stable> [feed-checkout]}
root=$(cd "$(dirname "$0")/.." && pwd)
src="$root/dist/rust-feeds/mipsel-3.4_kn/$version"
feed=${3:-${TMPDIR:?set TMPDIR or pass feed-checkout}/feed}

case "$channel" in
    dev|stable) ;;
    *) echo "invalid channel: $channel (expected dev or stable)" >&2; exit 2 ;;
esac

[ -d "$src" ] || { echo "no build for $version: $src" >&2; exit 2; }
[ -d "$feed/.git" ] || { echo "feed checkout missing: $feed" >&2; exit 2; }

# Destination directories per channel
if [ "$channel" = dev ]; then
    dests="dev/mipsel-3.4_kn"
else
    dests="stable/mipsel-3.4_kn root/mipsel-3.4_kn"
fi

for dest in $dests; do
    dir="$feed/$dest"
    mkdir -p "$dir"
    cp "$src"/*.ipk "$dir/"
    cp "$src/Packages" "$src/Packages.gz" "$dir/"
done

cd "$feed"
git add -A
if git diff --cached --quiet; then
    echo "$version already published to $channel"
    exit 0
fi

git commit -q -m "feed: $version"

# Retry push up to 3 times against concurrent updates
attempt=0
while [ $attempt -lt 3 ]; do
    if git pull --rebase -q origin gh-pages; then
        if git push -q origin gh-pages; then
            echo "published $version to $channel"
            exit 0
        fi
    fi
    attempt=$((attempt + 1))
    sleep 1
done

echo "failed to push feed after 3 attempts" >&2
exit 1
