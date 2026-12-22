#!/bin/sh
# Offline stand for packaging/build-amneziawg-module.sh (no network, stub make).
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
script="$script_dir/build-amneziawg-module.sh"
sh -n "$script"
test_dir=$(mktemp -d "${TMPDIR:-/tmp}/n2s-awg-build.XXXXXX")
test_dir=$(CDPATH= cd -- "$test_dir" && pwd)
trap 'rm -rf "$test_dir"' 0
mkdir -p "$test_dir/bin"

cat > "$test_dir/bin/make" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$N2S_FAKE_MAKE_LOG"
kernel_dir= src_dir=
while [ $# -gt 0 ]; do
  case "$1" in
    -C) kernel_dir=$2; shift 2 ;;
    M=*) src_dir=${1#M=}; shift ;;
    *) shift ;;
  esac
done
[ -n "$kernel_dir" ] && [ -n "$src_dir" ] || { echo "stub make: missing -C/M=" >&2; exit 1; }
vermagic=${N2S_FAKE_MAKE_VERMAGIC:-$(cat "$kernel_dir/include/config/kernel.release")}
printf 'ELF\000vermagic=%s SMP mod_unload\0' "$vermagic" > "$src_dir/amneziawg.ko"
STUB
chmod +x "$test_dir/bin/make"

setup() {
  rm -rf "$test_dir/headers" "$test_dir/src" "$test_dir/out"
  mkdir -p "$test_dir/headers/include/config" "$test_dir/src"
  printf '%s\n' "$1" > "$test_dir/headers/include/config/kernel.release"
}
run_build() {
  PATH="$test_dir/bin:$PATH" \
  N2S_FAKE_MAKE_LOG="$test_dir/make.log" \
  KERNEL_DIR="$test_dir/headers" \
  AMNEZIAWG_SRC="$test_dir/src" \
  OUT_DIR="$test_dir/out" \
  sh "$script" "$@"
}

# Success: headers match kernel release.
setup 4.9-ndm-6
: > "$test_dir/make.log"
PATH="$test_dir/bin:$PATH" N2S_FAKE_MAKE_LOG="$test_dir/make.log" \
  KERNEL_DIR="$test_dir/headers" AMNEZIAWG_SRC="$test_dir/src" \
  N2S_UNAME_R=4.9-ndm-6 OUT_DIR="$test_dir/out" sh "$script" > "$test_dir/out.log"
tr '\000' '\n' < "$test_dir/out/amneziawg.ko" | grep -q "vermagic=4.9-ndm-6"
[ "$(cat "$test_dir/out/amneziawg.version")" = "4.9-ndm-6" ]
grep -q -- "-C $test_dir/headers" "$test_dir/make.log"
grep -q -- "M=$test_dir/src" "$test_dir/make.log"
printf 'module build success: passed\n'

# Headers for another release: explicit error naming both versions.
setup 4.9-ndm-5
if out=$(N2S_UNAME_R=4.9-ndm-6 run_build 2>&1); then
  echo "expected header mismatch failure: $out" >&2; exit 1
fi
case "$out" in
  *"4.9-ndm-5"*"4.9-ndm-6"*) ;;
  *) echo "missing both versions in header mismatch: $out" >&2; exit 1 ;;
esac
printf 'module build header mismatch: passed\n'

# make produced a module with foreign vermagic.
setup 4.9-ndm-6
if out=$(N2S_FAKE_MAKE_VERMAGIC=4.9-ndm-5 N2S_UNAME_R=4.9-ndm-6 run_build 2>&1); then
  echo "expected vermagic mismatch failure: $out" >&2; exit 1
fi
case "$out" in
  *"amneziawg.ko vermagic 4.9-ndm-5 != kernel 4.9-ndm-6"*) ;;
  *) echo "missing vermagic mismatch text: $out" >&2; exit 1 ;;
esac
[ ! -e "$test_dir/out/amneziawg.ko" ]
printf 'module build vermagic mismatch: passed\n'

# Missing KERNEL_DIR / AMNEZIAWG_SRC: explicit errors, no silent success.
setup 4.9-ndm-6
if out=$(N2S_UNAME_R=4.9-ndm-6 PATH="$test_dir/bin:$PATH" N2S_FAKE_MAKE_LOG="$test_dir/make.log" AMNEZIAWG_SRC="$test_dir/src" OUT_DIR="$test_dir/out" sh "$script" 2>&1); then
  echo "expected missing KERNEL_DIR failure: $out" >&2; exit 1
fi
case "$out" in *KERNEL_DIR*) ;; *) echo "missing KERNEL_DIR error text: $out" >&2; exit 1 ;; esac
if out=$(N2S_UNAME_R=4.9-ndm-6 PATH="$test_dir/bin:$PATH" N2S_FAKE_MAKE_LOG="$test_dir/make.log" KERNEL_DIR="$test_dir/headers" OUT_DIR="$test_dir/out" sh "$script" 2>&1); then
  echo "expected missing SRC failure: $out" >&2; exit 1
fi
case "$out" in *AMNEZIAWG_SRC*) ;; *) echo "missing AMNEZIAWG_SRC error text: $out" >&2; exit 1 ;; esac
printf 'module build missing inputs: passed\n'

# Real module build requires upstream sources + matching ndm kernel headers;
# only the stand is exercised here.
