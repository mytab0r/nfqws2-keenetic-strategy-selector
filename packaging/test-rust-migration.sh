#!/bin/sh
# Exercise default Rust profile selection, opkg feed bootstrap and Go hook cleanup.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/n2s-rust-migration.XXXXXX")
trap 'rm -rf "$tmp"' 0
sed -n '/^detect_active_profile() {/,/^}/p; /^ensure_compact_feed() {/,/^}/p; /^cleanup_go_hooks() {/,/^}/p' \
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

for dir in "$tmp/hooks/opt/etc/ndm/netfilter.d" "$tmp/hooks/etc/nfqws2-strategy"; do
  mkdir -p "$dir"
  printf '%s\n' '#!/bin/sh' '# AWG2 split-routing firewall hook — managed by nfqws2-strategy. DO NOT EDIT.' > "$dir/90-awg2.sh"
  printf '%s\n' '#!/bin/sh' '# AWG2 multi-tunnel policy routing hook - managed by nfqws2-strategy.' > "$dir/91-awg2-multi.sh"
  printf '%s\n' '# OpenWrt firewall4 forward accepts for AWG2 (managed).' > "$dir/92-awg2-fw4.sh"
  printf '%s\n' '#!/bin/sh' '# NFQWS DNS Server: managed private socket routes' 'iptables -t mangle -A PREROUTING -j MARK' > "$dir/93-nfqws-dns.sh"
  printf '%s\n' '# user hook' > "$dir/90-awg2.user"
  ln -s /nonexistent "$dir/91-awg2-multi.link"
done
printf '%s\n' '#!/bin/sh' '# user script' > "$tmp/hooks/opt/etc/ndm/netfilter.d/93-nfqws-dns.user"
mv "$tmp/hooks/opt/etc/ndm/netfilter.d/93-nfqws-dns.user" "$tmp/hooks/opt/etc/ndm/netfilter.d/93-user.sh"
printf '%s\n' '#!/bin/sh' '# NFQWS DNS Server: another service' > "$tmp/hooks/opt/etc/ndm/netfilter.d/93-foreign.sh"
cleanup_go_hooks "$tmp/hooks"
for dir in "$tmp/hooks/opt/etc/ndm/netfilter.d" "$tmp/hooks/etc/nfqws2-strategy"; do
  for f in 90-awg2.sh 91-awg2-multi.sh 92-awg2-fw4.sh 93-nfqws-dns.sh; do
    [ ! -e "$dir/$f" ] && [ ! -L "$dir/$f" ]
  done
  [ -f "$dir/90-awg2.user" ] && [ -L "$dir/91-awg2-multi.link" ]
done
[ -f "$tmp/hooks/opt/etc/ndm/netfilter.d/93-user.sh" ]
[ -f "$tmp/hooks/opt/etc/ndm/netfilter.d/93-foreign.sh" ]
cleanup_go_hooks "$tmp/hooks"
printf '%s\n' 'Rust migration defaults, feed bootstrap and Go hook cleanup passed'
