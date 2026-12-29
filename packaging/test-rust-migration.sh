#!/bin/sh
# Exercise default Rust profile selection, opkg feed bootstrap and Go hook cleanup.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/n2s-rust-migration.XXXXXX")
trap 'rm -rf "$tmp"' 0
sed -n '/^detect_active_profile() {/,/^}/p; /^ensure_compact_feed() {/,/^}/p' \
  "$script_dir/install.sh" > "$tmp/functions"
. "$tmp/functions"

cat > "$tmp/full-rust" <<'SH'
#!/bin/sh
[ "$1/$2" = 'prepare-go-routing/--supported' ] && echo go-routing-v1
SH
cat > "$tmp/legacy-go" <<'SH'
#!/bin/sh
exit 2
SH
chmod 700 "$tmp/full-rust" "$tmp/legacy-go"
ln -s "$tmp/compact" "$tmp/compact-link"
[ "$(detect_active_profile openwrt "$tmp/legacy-go" "$tmp/compact")" = full ]
[ "$(detect_active_profile entware "$tmp/full-rust" "$tmp/compact")" = full ]
[ "$(detect_active_profile entware "$tmp/legacy-go" "$tmp/compact")" = compact ]
[ "$(detect_active_profile entware "$tmp/missing" "$tmp/compact")" = compact ]
[ "$(detect_active_profile entware "$tmp/compact-link" "$tmp/compact")" = compact ]

mkdir -p "$tmp/root/opt/etc/opkg"
PLATFORM=entware PM=opkg REPO=mytab0r/example
updates=$tmp/root/updates
opkg() { printf '%s\n' "$*" >> "$updates"; }
ensure_compact_feed "$tmp/root/opt/etc/opkg"
grep -Fqx 'src/gz n2s-panel https://raw.githubusercontent.com/mytab0r/example/gh-pages/stable/mipsel-3.4_kn mipsel-3.4_kn' \
  "$tmp/root/opt/etc/opkg/n2s-panel.conf"
[ "$(wc -l < "$updates")" -eq 1 ]
ensure_compact_feed "$tmp/root/opt/etc/opkg"
[ "$(wc -l < "$updates")" -eq 1 ]
rm -f "$tmp/root/opt/etc/opkg/n2s-panel.conf"
printf '%s\n' 'src/gz n2s-panel https://example.invalid/feed mipsel-3.4_kn' > "$tmp/root/opt/etc/opkg.conf"
ensure_compact_feed "$tmp/root/opt/etc/opkg"
[ ! -e "$tmp/root/opt/etc/opkg/n2s-panel.conf" ]
[ "$(wc -l < "$updates")" -eq 1 ]
rm -f "$tmp/root/opt/etc/opkg.conf"
PLATFORM=openwrt ensure_compact_feed "$tmp/root/opt/etc/opkg"
[ ! -e "$tmp/root/opt/etc/opkg/n2s-panel.conf" ]
rm -f "$tmp/root/opt/etc/opkg.conf"

# N2S_CHANNEL=dev переключает feed на dev-ветку.
N2S_CHANNEL=dev ensure_compact_feed "$tmp/root/opt/etc/opkg"
grep -Fqx 'src/gz n2s-panel https://raw.githubusercontent.com/mytab0r/example/gh-pages/dev/mipsel-3.4_kn mipsel-3.4_kn' \
  "$tmp/root/opt/etc/opkg/n2s-panel.conf"

# Смена канала stable→dev переписывает feed-строку (не дублирует).
N2S_CHANNEL=stable ensure_compact_feed "$tmp/root/opt/etc/opkg"
grep -Fqx 'src/gz n2s-panel https://raw.githubusercontent.com/mytab0r/example/gh-pages/stable/mipsel-3.4_kn mipsel-3.4_kn' \
  "$tmp/root/opt/etc/opkg/n2s-panel.conf"
[ "$(grep -c 'n2s-panel' "$tmp/root/opt/etc/opkg/n2s-panel.conf")" -eq 1 ]

printf '%s\n' 'Rust migration defaults and feed bootstrap passed'
