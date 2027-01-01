#!/bin/sh
# Exercise the OpenWrt apk dependency selection without touching a router.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
test_dir=$(mktemp -d "${TMPDIR:-/tmp}/n2s-install-deps.XXXXXX")
test_dir=$(CDPATH= cd -- "$test_dir" && pwd)
case "$test_dir" in /*/n2s-install-deps.*) ;; *) echo 'unexpected test directory' >&2; exit 1 ;; esac
trap 'rm -rf "$test_dir"' 0
mkdir -p "$test_dir/bin"
cat > "$test_dir/bin/apk" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$N2S_TEST_APK_LOG"
EOF
chmod +x "$test_dir/bin/apk"
PATH="$test_dir/bin:$PATH"
N2S_TEST_APK_LOG="$test_dir/apk.log"
export PATH N2S_TEST_APK_LOG

# Source only the function under test; the installer entrypoint must not run.
sed -n '/^install_dependencies() {/,/^}/p' "$script_dir/install.sh" > "$test_dir/function.sh"
. "$test_dir/function.sh"
https_prepare() { printf 'checked\n' > "$test_dir/https-prepared"; }
say() { :; }
die() { echo "$*" >&2; exit 1; }
PM=apk
PLATFORM=openwrt
install_dependencies
[ "$(cat "$test_dir/https-prepared")" = checked ]

[ "$(wc -l < "$N2S_TEST_APK_LOG")" -eq 1 ]
set -- $(cat "$N2S_TEST_APK_LOG")
for required in --update-cache add iptables-nft ip6tables-nft iptables-mod-nfqueue; do
  found=0
  for arg do [ "$arg" = "$required" ] && found=1; done
  [ "$found" -eq 1 ] || { echo "missing apk argument: $required" >&2; exit 1; }
done
for virtual in iptables ip6tables; do
  for arg do
    [ "$arg" != "$virtual" ] || { echo "unresolved apk virtual package: $virtual" >&2; exit 1; }
  done
done
printf 'OpenWrt apk dependencies: passed\n'

# deps.sh: explicit warning when amneziawg.ko was built for another kernel.
deps_sh="$script_dir/compact/deps.sh"
sh -n "$deps_sh"
mkdir -p "$test_dir/deps" "$test_dir/awgbin"
printf '#!/bin/sh\n' > "$test_dir/awgbin/amneziawg-go"
chmod +x "$test_dir/awgbin/amneziawg-go"
ko_prefixed="$test_dir/deps/prefixed.ko"
printf 'ELF\000vermagic=4.9-ndm-5 SMP mod_unload\0' > "$ko_prefixed"
ko_bare="$test_dir/deps/bare.ko"
printf 'ELF\0004.9-ndm-5 SMP mod_unload modversions\0' > "$ko_bare"
N2S_DEPS_LIB_ONLY=1
export N2S_DEPS_LIB_ONLY
. "$deps_sh"
[ "$(ko_vermagic "$ko_prefixed")" = "4.9-ndm-5" ]
[ "$(ko_vermagic "$ko_bare")" = "4.9-ndm-5" ]
AWG_DIR="$test_dir/awgbin"
N2S_AWG_KO="$ko_bare"
N2S_UNAME_R=4.9-ndm-6
out=$(ensure_awg_engine 2>&1)
case "$out" in
  *"amneziawg.ko vermagic 4.9-ndm-5 != kernel 4.9-ndm-6"*) ;;
  *) echo "missing vermagic mismatch warning: $out" >&2; exit 1 ;;
esac
N2S_UNAME_R=4.9-ndm-5
out=$(ensure_awg_engine 2>&1)
case "$out" in
  *warning*) echo "unexpected warning for matching vermagic: $out" >&2; exit 1 ;;
esac
# deps.sh больше не устанавливает amneziawg-go: единственный userspace AWG-движок
# — awgtun-cli, доставляемый фидом nfqws2-strategy-awgtun. ensure_awg_engine
# удалена; проверяем, что её нет в скрипте (иначе тест ниже молча пропустит удаление).
! grep -q 'ensure_awg_engine' "$deps_sh" || { echo "ensure_awg_engine still present in deps.sh" >&2; exit 1; }
printf 'amneziawg-go not installed by deps.sh: passed\n'
