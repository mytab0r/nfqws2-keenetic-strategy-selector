#!/bin/sh
# Build amneziawg.ko against the running (or given) kernel release headers.
# No release is hardcoded: KERNEL_DIR must match RELEASE.
set -eu
RELEASE=${N2S_UNAME_R:-$(uname -r 2>/dev/null || true)}
KERNEL_DIR=${KERNEL_DIR:-${KDIR:-}}
AMNEZIAWG_SRC=${AMNEZIAWG_SRC:-}
OUT_DIR=${OUT_DIR:-./out/amneziawg/$RELEASE}
ARCH=${ARCH:-}
CROSS_COMPILE=${CROSS_COMPILE:-}

die() { echo "build-amneziawg-module: $*" >&2; exit 1; }

[ -n "$RELEASE" ] || die "не определён release ядра (задайте N2S_UNAME_R или запустите на ядре)"
[ -n "$KERNEL_DIR" ] || die "не задан KERNEL_DIR (каталог заголовков ядра для $RELEASE)"
[ -d "$KERNEL_DIR" ] || die "KERNEL_DIR не каталог: $KERNEL_DIR"

release_file=
for f in "$KERNEL_DIR/include/config/kernel.release" "$KERNEL_DIR/kernel.release"; do
  [ -f "$f" ] && { release_file=$f; break; }
done
[ -n "$release_file" ] || die "в $KERNEL_DIR не найден include/config/kernel.release или kernel.release (нужны заголовки ядра $RELEASE)"
headers=$(tr -d ' \r\n' < "$release_file")
[ "$headers" = "$RELEASE" ] || die "заголовки ядра $headers != kernel $RELEASE (KERNEL_DIR=$KERNEL_DIR)"

tmp_src=
cleanup() { if [ -n "$tmp_src" ]; then rm -rf "$tmp_src"; fi; }
trap cleanup EXIT HUP INT TERM

if [ -z "$AMNEZIAWG_SRC" ]; then
  if [ -n "${AMNEZIAWG_SRC_URL:-}" ]; then
    command -v git >/dev/null 2>&1 || die "AMNEZIAWG_SRC_URL задан, но git не найден"
    tmp_src=$(mktemp -d "${TMPDIR:-/tmp}/n2s-awg-src.XXXXXX") || die "не удалось создать временный каталог"
    if [ -n "${AMNEZIAWG_SRC_REF:-}" ]; then
      git clone --depth 1 --branch "$AMNEZIAWG_SRC_REF" "$AMNEZIAWG_SRC_URL" "$tmp_src/src" >&2
    else
      git clone --depth 1 "$AMNEZIAWG_SRC_URL" "$tmp_src/src" >&2
    fi
    AMNEZIAWG_SRC="$tmp_src/src"
  else
    die "не задан AMNEZIAWG_SRC (каталог исходников модуля) или AMNEZIAWG_SRC_URL"
  fi
fi
[ -d "$AMNEZIAWG_SRC" ] || die "AMNEZIAWG_SRC не каталог: $AMNEZIAWG_SRC"

set -- -C "$KERNEL_DIR" M="$AMNEZIAWG_SRC" ARCH="$ARCH" CROSS_COMPILE="$CROSS_COMPILE"
if [ -n "${CC:-}" ]; then set -- "$@" "CC=$CC"; fi
make "$@" modules

ko="$AMNEZIAWG_SRC/amneziawg.ko"
if [ ! -f "$ko" ]; then
  ko=$(find "$AMNEZIAWG_SRC" -type f -name amneziawg.ko 2>/dev/null | head -n1 || true)
fi
[ -n "$ko" ] && [ -f "$ko" ] || die "make не создал amneziawg.ko в $AMNEZIAWG_SRC"

ko_vermagic() {
  [ -f "$1" ] || return 1
  if command -v modinfo >/dev/null 2>&1; then
    v=$(modinfo -F vermagic "$1" 2>/dev/null | head -n1)
    [ -n "$v" ] && { printf '%s\n' "${v%% *}"; return 0; }
  fi
  tr '\000' '\n' < "$1" | sed -n \
    -e 's/^vermagic=\([^ ]*\).*/\1/p' \
    -e 's/^\([0-9][0-9A-Za-z._-]*\) .*SMP.*/\1/p' \
    -e 's/^\([0-9][0-9A-Za-z._-]*\) .*mod_unload.*/\1/p' | head -n1
}
vermagic=$(ko_vermagic "$ko" || true)
[ -n "$vermagic" ] || die "amneziawg.ko vermagic не распознан ($ko)"
[ "$vermagic" = "$RELEASE" ] || die "amneziawg.ko vermagic $vermagic != kernel $RELEASE"

mkdir -p "$OUT_DIR"
cp "$ko" "$OUT_DIR/amneziawg.ko"
printf '%s\n' "$RELEASE" > "$OUT_DIR/amneziawg.version"
echo "собран amneziawg.ko: $OUT_DIR/amneziawg.ko (release $RELEASE)"
