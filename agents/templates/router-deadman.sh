#!/bin/sh
# n2s-deadman.sh — откат неподтверждённого изменения на роутере.
# Устанавливается scripts/agent/router_change.sh; руками не править.
#
# Состояние в /opt/var/n2s-rollback:
#   files.tgz   — снапшот /opt-путей, снятый ДО изменения
#   deadline    — epoch, после которого откат срабатывает сам
#   rolledback  — маркер «откат уже был» (не откатывать по кругу)
#
# Запускается раз в минуту из cron. Без аргументов откатывает только после
# deadline; с --force — немедленно (так делает router_change.sh при красном verify).
DIR=/opt/var/n2s-rollback
LOG=/opt/var/log/n2s-deadman.log

say() { echo "$(date -u +%FT%TZ) $*" >> "$LOG"; }

FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

[ -f "$DIR/deadline" ] || exit 0
DEADLINE=$(cat "$DIR/deadline" 2>/dev/null)
NOW=$(date +%s)

if [ "$FORCE" -ne 1 ]; then
  case "$DEADLINE" in ''|*[!0-9]*) exit 0 ;; esac
  [ "$NOW" -ge "$DEADLINE" ] || exit 0
  say "deadline истёк ($NOW >= $DEADLINE) — откат"
else
  say "принудительный откат по команде с proxmox"
fi

if [ ! -f "$DIR/files.tgz" ]; then
  say "ОШИБКА: нет $DIR/files.tgz — откат невозможен"
  exit 1
fi

rm -f "$DIR/deadline"
touch "$DIR/rolledback"

tar -C / -xzf "$DIR/files.tgz" 2>>"$LOG" || say "tar вернул ошибку (часть файлов могла не восстановиться)"
say "снапшот восстановлен"

[ -x /opt/etc/init.d/S52nfqws2-strategy ] && /opt/etc/init.d/S52nfqws2-strategy restart >> "$LOG" 2>&1
[ -x /opt/etc/init.d/S51nfqws2 ] && /opt/etc/init.d/S51nfqws2 restart >> "$LOG" 2>&1

i=0
while [ "$i" -lt 6 ]; do
  sleep 5
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 http://127.0.0.1:8090/ 2>/dev/null)
  [ "$code" = "200" ] && { say "откат завершён: панель отвечает 200"; exit 0; }
  i=$((i + 1))
done

say "панель не отвечает после восстановления — reboot"
sync
reboot
