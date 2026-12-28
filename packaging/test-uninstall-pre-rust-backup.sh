#!/bin/sh
# Убедиться, что uninstall.sh сохраняет пре-Rust артефакты сервиса в
# /opt/root/pre-rust-<ts> (переопределяется через N2S_PRE_RUST_ROOT) и не
# трогает пользовательские данные в DATA (задача 2.4.2 change rust-awg-selfheal).
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/n2s-uninstall-pre-rust.XXXXXX")
trap 'rm -rf "$tmp"' 0

# Извлечь только функцию бэкапа; весь uninstall.sh запускать нельзя — он удаляет
# реальные файлы сервиса и вызывает iptables/ipset.
sed -n '/^pre_rust_backup() {/,/^}/p' "$script_dir/uninstall.sh" > "$tmp/functions"
. "$tmp/functions"

say() { :; }  # тест не проверяет текст сообщений

# Выделить изолированный каталог-стенд вместо реального /opt/root.
PRE_RUST_ROOT="$tmp/opt-root"
export N2S_PRE_RUST_ROOT="$PRE_RUST_ROOT"

# Сервисные файлы пре-Rust установки (которые uninstall удаляет).
DATA="$tmp/data"
mkdir -p "$DATA"
INIT="$tmp/init/S52nfqws2-strategy"
BIN="$tmp/bin/n2s"
OLD_BIN="$tmp/bin/nfqws2-strategy"
PIDFILE="$tmp/run/nfqws2-strategy.pid"
LOGFILE="$tmp/log/nfqws2-strategy.log"
mkdir -p "$(dirname "$INIT")" "$(dirname "$BIN")" "$(dirname "$OLD_BIN")" \
  "$(dirname "$PIDFILE")" "$(dirname "$LOGFILE")"
printf 'old init\n' > "$INIT"
printf 'old bin\n' > "$BIN"
printf 'old binary\n' > "$OLD_BIN"
printf '1234\n' > "$PIDFILE"
printf 'old log line\n' > "$LOGFILE"
# Пользовательские данные — должны остаться нетронутыми и не попадать в бэкап.
printf '{"servers":[]}\n' > "$DATA/awg.json"
printf 'user blob\n' > "$DATA/store-backup.json"

# active_compact=1: компректные артефакты тоже сохраняются в бэкап.
active_compact=1
compact_dir="$tmp/lib/nfqws2-strategy"
mkdir -p "$compact_dir"
printf 'repair\n' > "$compact_dir/.compact-repair"
printf 'previous\n' > "$compact_dir/.compact-previous"

pre_rust_backup

ts_dir=$(ls -1dt "$PRE_RUST_ROOT"/pre-rust-* | head -n1)
[ -n "$ts_dir" ] || { echo "backup dir not created in $PRE_RUST_ROOT" >&2; exit 1; }
case "$ts_dir" in "$PRE_RUST_ROOT"/pre-rust-*) ;; *) echo "bad backup dir name: $ts_dir" >&2; exit 1 ;; esac

# Все сервисные файлы скопированы в бэкап (плоско, по имени файла; все имена уникальны).
for f in S52nfqws2-strategy n2s nfqws2-strategy nfqws2-strategy.pid nfqws2-strategy.log; do
  [ -f "$ts_dir/$f" ] || { echo "missing in backup: $f" >&2; exit 1; }
done
# Компректные артефакты скопированы.
[ -f "$ts_dir/.compact-repair" ] || { echo "missing .compact-repair in backup" >&2; exit 1; }
[ -f "$ts_dir/.compact-previous" ] || { echo "missing .compact-previous in backup" >&2; exit 1; }

# Пользовательские данные не попали в бэкап и не изменились.
[ ! -e "$ts_dir/awg.json" ] && [ ! -e "$ts_dir/store-backup.json" ] || { echo "user data leaked into backup" >&2; exit 1; }
[ "$(cat "$DATA/awg.json")" = '{"servers":[]}' ] || { echo "DATA/awg.json modified" >&2; exit 1; }
[ "$(cat "$DATA/store-backup.json")" = 'user blob' ] || { echo "DATA/store-backup.json modified" >&2; exit 1; }

# Бэкап создаётся только для существующих файлов: отсутствующий не ломает прогон.
rm -f "$OLD_BIN"
sleep 1  # разные секунды: второй бэкап — в свою директорию
pre_rust_backup
ts_dir=$(ls -1dt "$PRE_RUST_ROOT"/pre-rust-* | head -n1)
[ -f "$ts_dir/S52nfqws2-strategy" ] || { echo "second backup missing init" >&2; exit 1; }
[ ! -e "$ts_dir/nfqws2-strategy" ] || { echo "removed file reappeared in backup" >&2; exit 1; }

sh -n "$script_dir/uninstall.sh"
printf 'uninstall pre-rust backup: passed\n'
