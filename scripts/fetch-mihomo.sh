#!/bin/sh
# Download the pinned official mihomo binary for a router arch and verify its SHA256.
# Usage: sh scripts/fetch-mihomo.sh <arch> <out-dir>  (writes <out-dir>/mihomo)
set -eu
[ "$#" = 2 ] || { echo "usage: $0 <arch> <out-dir>" >&2; exit 2; }
arch=$1 out=$2
pin_info=$(python3 - "$arch" "$(dirname "$0")/.." <<'PY'
import importlib.util, sys
from pathlib import Path
root = Path(sys.argv[2]).resolve()
sys.path.insert(0, str(root / "scripts"))
spec = importlib.util.spec_from_file_location("builder", root / "scripts/build-compact-feed.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
key = mod.awgtun_arch(sys.argv[1])
if key is None:
    sys.exit(f"unsupported mihomo architecture {sys.argv[1]!r}")
pin = mod.MIHOMO_SHA256.get(key, "")
if not pin:
    sys.exit(f"mihomo SHA256 not pinned for arch {key}")
print(key, mod.MIHOMO_ASSET[key], mod.MIHOMO_VERSION, pin)
PY
) || exit 2
read -r key asset version pin <<EOF
$pin_info
EOF
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
url="https://github.com/MetaCubeX/mihomo/releases/download/$version/$asset-$version.gz"
curl -fsSL --retry 3 -o "$tmp/mihomo.gz" "$url"
mkdir -p "$out"
gzip -dc "$tmp/mihomo.gz" > "$out/mihomo"
printf '%s  %s\n' "$pin" "$out/mihomo" | sha256sum -c -
chmod 0755 "$out/mihomo"
echo "$out/mihomo ($key $version)"
