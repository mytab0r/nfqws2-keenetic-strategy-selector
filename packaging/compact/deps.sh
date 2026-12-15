#!/bin/sh
# Silent dependency reconciliation run after panel install/update and from the
# unified installer. Best effort: never fail the panel installation.
# Installs only packages this project knows and supports.
set -u
REPO="mytab0r/nfqws2-keenetic-strategy-selector"
ENGINE_REPO="https://nfqws.github.io/nfqws2-keenetic"
log() { echo "[nfqws2-strategy] deps: $*"; }

if [ -f /etc/openwrt_release ] || { [ -f /etc/rc.common ] && [ -d /etc/init.d ]; }; then
  PLATFORM=openwrt
  AWG_DIR=/usr/bin
  DNS_CHECK=/etc/init.d/dnsmasq
else
  PLATFORM=entware
  AWG_DIR=/opt/usr/bin
  DNS_CHECK=/opt/etc/init.d/S56dnsmasq
fi

fetch_to() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 15 --max-time 45 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 45 -O "$2" "$1"
  else
    return 1
  fi
}
fetch_text() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --connect-timeout 15 --max-time 45 "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 45 -O - "$1"
  else
    return 1
  fi
}
pm_install() {
  if command -v apk >/dev/null 2>&1; then
    apk add "$@" >/dev/null 2>&1 || { apk --update-cache add "$@" >/dev/null 2>&1; }
  elif command -v opkg >/dev/null 2>&1; then
    opkg update >/dev/null 2>&1 || true
    opkg install "$@" >/dev/null 2>&1
  elif [ -x /opt/bin/opkg ]; then
    /opt/bin/opkg update >/dev/null 2>&1 || true
    /opt/bin/opkg install "$@" >/dev/null 2>&1
  else
    return 1
  fi
}

ensure_dns() {
  [ -e "$DNS_CHECK" ] && return 0
  command -v dnsmasq >/dev/null 2>&1 && return 0
  [ -x /opt/sbin/dnsmasq ] || [ -x /usr/sbin/dnsmasq ] && return 0
  if [ "$PLATFORM" = openwrt ]; then
    log "installing dnsmasq"
    pm_install dnsmasq && return 0
  else
    log "installing dnsmasq-full"
    pm_install dnsmasq-full && return 0
  fi
  log "warning: dnsmasq is still missing"
}

ensure_nfqws2() {
  command -v nfqws2 >/dev/null 2>&1 && return 0
  [ -x /usr/bin/nfqws2 ] || [ -x /opt/usr/bin/nfqws2 ] && return 0
  log "configuring NFQWS2 feed and installing nfqws2-keenetic"
  if command -v apk >/dev/null 2>&1; then
    mkdir -p /etc/apk/keys /etc/apk/repositories.d
    fetch_to "$ENGINE_REPO/openwrt/nfqws2-keenetic.pem" /etc/apk/keys/nfqws2-keenetic.pem || return 1
    printf '%s\n' "$ENGINE_REPO/openwrt/packages.adb" > /etc/apk/repositories.d/nfqws2-keenetic.list
    apk --update-cache add nfqws2-keenetic >/dev/null 2>&1 || return 1
  elif [ "$PLATFORM" = openwrt ]; then
    mkdir -p /etc/opkg
    key=$(mktemp /tmp/nfqws2-key.XXXXXX) || return 1
    fetch_to "$ENGINE_REPO/openwrt/nfqws2-keenetic.pub" "$key" || { rm -f "$key"; return 1; }
    opkg-key add "$key" >/dev/null 2>&1 || { rm -f "$key"; return 1; }
    rm -f "$key"
    printf '%s\n' "src/gz nfqws2-keenetic $ENGINE_REPO/openwrt" > /etc/opkg/nfqws2-keenetic.conf
    opkg update >/dev/null 2>&1 || true
    opkg install nfqws2-keenetic >/dev/null 2>&1 || return 1
  else
    mkdir -p /opt/etc/opkg
    printf '%s\n' "src/gz nfqws2-keenetic $ENGINE_REPO/all" > /opt/etc/opkg/nfqws2-keenetic.conf
    pm_install nfqws2-keenetic || return 1
  fi
  if command -v nfqws2 >/dev/null 2>&1 || [ -x /usr/bin/nfqws2 ] || [ -x /opt/usr/bin/nfqws2 ]; then
    log "installed nfqws2"
    return 0
  fi
  log "warning: nfqws2 is still missing"
  return 1
}

ensure_awg_engine() {
  [ -d /sys/module/amneziawg ] && return 0
  [ -x "$AWG_DIR/amneziawg-go" ] && return 0
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    armv7*) arch=arm ;;
    mipsel*|mipsle*) arch=mipsle ;;
    mips*) arch=mips ;;
    *) log "warning: unsupported architecture $(uname -m) for AWG engine"; return 1 ;;
  esac
  name="awg-engine-linux-$arch.tar.gz"
  base="https://github.com/$REPO/releases/latest/download"
  tmp=$(mktemp -d /tmp/n2s-deps.XXXXXX) || return 1
  fetch_to "$base/SHA256SUMS" "$tmp/SHA256SUMS" || { log "warning: cannot download $name checksums"; rm -rf "$tmp"; return 1; }
  fetch_to "$base/$name" "$tmp/$name" || { log "warning: cannot download $name"; rm -rf "$tmp"; return 1; }
  want=$(awk -v n="$name" '$2 == n {print $1}' "$tmp/SHA256SUMS")
  [ -n "$want" ] || { log "warning: no checksum for $name"; rm -rf "$tmp"; return 1; }
  have=$(sha256sum "$tmp/$name" | awk '{print $1}')
  [ "$want" = "$have" ] || { log "warning: checksum mismatch for $name"; rm -rf "$tmp"; return 1; }
  mkdir -p "$AWG_DIR"
  tar -xzf "$tmp/$name" -C "$tmp" amneziawg-go || { rm -rf "$tmp"; return 1; }
  mv "$tmp/amneziawg-go" "$AWG_DIR/amneziawg-go"
  chmod 755 "$AWG_DIR/amneziawg-go"
  rm -rf "$tmp"
  log "installed amneziawg-go ($arch)"
  return 0
}

ensure_dns || true
ensure_nfqws2 || true
ensure_awg_engine || true
exit 0
