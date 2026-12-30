#!/bin/sh
# Build native payloads for Entware, or stage them for an OpenWrt SDK.
set -eu
if [ "$#" != 3 ]; then
    echo 'usage: sh scripts/build-rust-compact.sh <arm64|armv7|mipsel|mips|x86_64> <package-architecture> <version>' >&2
    exit 2
fi
case "$1" in
    arm64) target=aarch64-unknown-linux-musl ;;
    armv7) target=armv7-unknown-linux-musleabihf ;;
    mipsle|mipsel) target=mipsel-unknown-linux-musl ;;
    mips) target=mips-unknown-linux-musl ;;
    x86_64) target=x86_64-unknown-linux-musl ;;
    *) echo "unsupported native target: $1" >&2; exit 2 ;;
esac
case "$2" in ''|.*|*[!A-Za-z0-9._-]*) echo "invalid opkg architecture" >&2; exit 2 ;; esac
case "$3" in ''|.*|*[!A-Za-z0-9.+~-]*) echo "invalid package version" >&2; exit 2 ;; esac
version=$3
# The panel shows CHANGELOG.md in the "Что нового" window; a release without its
# own section would silently ship without a description of the changes.
# Channel determines which CHANGELOG sections are acceptable.
channel=${N2S_CHANNEL:-stable}
case "$channel" in
    dev|stable) ;;
    *) echo "invalid N2S_CHANNEL: $channel (expected dev or stable)" >&2; exit 2 ;;
esac
if ! grep -Fq "## [$version]" CHANGELOG.md; then
    if [ "$channel" != dev ] || ! grep -Fq "## [Unreleased]" CHANGELOG.md; then
        echo "CHANGELOG.md: нет раздела «## [$version]» — запишите изменения перед сборкой" >&2
        exit 2
    fi
fi
layout=${N2S_COMPACT_TOOLS:-separate}
case "$layout" in
    separate) ;;
    shared) version=$version+shared ;;
    *) echo "N2S_COMPACT_TOOLS must be separate or shared" >&2; exit 2 ;;
esac
# Both layouts use the same panel. The opkg build suffix distinguishes their
# dependency graphs when the package manager selects a candidate version.
export N2S_BUILD_VERSION="$3"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER=rust-lld
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
arch=$2
# Honor CARGO_TARGET_DIR so CI can keep build output off the root disk
target_dir=${CARGO_TARGET_DIR:-target}
case "$target" in
    mips*)
        # Tier-3 musl targets need rust-src and the target's C linker, compiler
        # and archiver (CARGO_TARGET_<TARGET>_LINKER, CC_<target>, AR_<target>).
        # Entware's mipsel is soft-float: the hard-float musl.cc toolchain links
        # a hard-float libc and the packaged ELF is rejected by rust_release_elf.py.
        var=CC_$(printf '%s' "$target" | tr '-' '_')
        upper=$(printf '%s' "$target" | tr 'a-z-' 'A-Z_')
        cc=$(eval "printf '%s' \"\${$var:-}\"")
        [ -n "$cc" ] || cc=$(eval "printf '%s' \"\${CARGO_TARGET_${upper}_LINKER:-}\"")
        case "$cc" in
            *muslsf-*|*/scripts/rust-mips-cc.py) ;;
            *) echo "$1: CC must be the soft-float musl cross compiler (musl.cc mipsel-linux-muslsf-cross or scripts/rust-mips-cc.py), got '${cc:-unset}'" >&2; exit 2 ;;
        esac
        # -Zbuild-std embeds absolute rust-src and registry paths in panics;
        # remap them so the engine binary (and its AWG_ENGINE_SHA256 pin) is
        # host-independent.
        sysroot=$(rustc +nightly-2026-07-11 --print sysroot)
        cargo_home="${CARGO_HOME:-$HOME/.cargo}"
        export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-Ctarget-feature=+crt-static -Clink-self-contained=no --remap-path-prefix=$sysroot=/rustc --remap-path-prefix=$cargo_home=/cargo"
        set -- +nightly-2026-07-11 build -Zbuild-std=std,panic_abort ;;
    *) set -- build ;;
esac
cargo_base="$*"
npm --prefix frontend run build:compact
if [ "$layout" = shared ]; then
    set -- "$@" -p nfqws2-tools
else
    set -- "$@" -p nfqws2-geo -p nfqws2-blockcheck -p nfqws2-runs -p nfqws2-strategies
fi
cargo "$@" --release --locked --target "$target" --target-dir "$target_dir" \
    --no-default-features --features nfqws2-strategy/compact \
    -p nfqws2-strategy -p nfqws2-trace -p nfqws2-tgws
bin="$target_dir/$target/release"
if [ "$layout" = shared ]; then
    set -- --shared-tools "$bin/nfqws2-tools"
else
    set -- --geo "$bin/nfqws2-geo" --runs "$bin/nfqws2-runs" --blockcheck "$bin/nfqws2-blockcheck" --strategies "$bin/nfqws2-strategies"
fi
out="dist/rust-feeds/$arch/$version"
if [ -n "${N2S_OPENWRT_ARCH:-}" ]; then
    out=${N2S_OPENWRT_RECIPE:?missing OpenWrt SDK recipe output directory}
    set -- "$@" --openwrt-arch "$N2S_OPENWRT_ARCH"
fi
if [ -n "${N2S_AWGTUN_BIN:-}" ]; then
    set -- "$@" --awgtun "$N2S_AWGTUN_BIN"
fi
if [ -n "${N2S_MIHOMO_BIN:-}" ]; then
    set -- "$@" --mihomo "$N2S_MIHOMO_BIN"
fi
# Cross-build n2s-awg-engine (Rust AmneziaWG userspace engine) for the same
# router target, stage it for the compact feed (aarch64/armv7/mipsel).
engine_bin="$target_dir/$target/release/n2s-awg-engine"
# shellcheck disable=SC2086 # cargo_base intentionally word-split
cargo $cargo_base --release --locked --target "$target" --target-dir "$target_dir" -p n2s-awg-engine
if [ ! -x "$engine_bin" ]; then
    echo "$1: engine binary not built at $engine_bin" >&2; exit 2
fi
set -- "$@" --awg-engine "$engine_bin"

python3 scripts/build-compact-feed.py "$@" --native-rust --panel "$bin/nfqws2-strategy" \
    --trace "$bin/nfqws2-trace" --tgws "$bin/nfqws2-tgws" \
    --version "$version" --arch "$arch" --out "$out"
