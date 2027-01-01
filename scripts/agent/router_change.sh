#!/usr/bin/env bash
# router_change.sh — единственный шлюз для изменений на живом Keenetic.
# Правила и классы изменений: docs/change-safety.md.
#
#   router_change.sh snapshot                 снять снапшот роутера (read-only)
#   router_change.sh verify                   проверить здоровье роутера
#   router_change.sh plan --why "..." [--cmd "..."]
#   router_change.sh apply --class C --why "..." --cmd "..." [--grace 900]
#   router_change.sh rollback                 откатить по снапшоту немедленно
#   router_change.sh list                     список снапшотов
#
# Классы D (KeeneticOS) и E (необратимое) шлюз не выполняет — только владелец.
set -uo pipefail

HOST="${N2S_ROUTER_HOST:-keenetic}"
SNAP_ROOT="${N2S_SNAPSHOT_ROOT:-${N2S_DATA_ROOT:-/mnt/data}/n2s-lab/router-snapshots}"  # machine-scan: allow /mnt/data
GRACE="${N2S_GRACE:-900}"
MAX_AGE="${N2S_SNAPSHOT_MAX_AGE:-1800}"
RDIR=/opt/var/n2s-rollback
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEADMAN="$ROOT/agents/templates/router-deadman.sh"

SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5 "$HOST")
# На роутере дефолтный PATH отдаёт busybox-tar, который не умеет наш формат
# снапшота; Entware-утилиты (/opt/bin) должны идти первыми.
rsh() { "${SSH[@]}" "export PATH=/opt/bin:/opt/sbin:/opt/usr/bin:/opt/usr/sbin:\$PATH; $*"; }
say() { echo "$*" >&2; }
die() { echo "ОШИБКА: $*" >&2; exit 2; }

# ------------------------------------------------------------------ snapshot
cmd_snapshot() {
  local ts dir version
  ts="$(date -u +%Y%m%d-%H%M%S)"
  dir="$SNAP_ROOT/$ts"
  mkdir -p "$dir" || die "не создан $dir"
  chmod 700 "$dir"

  rsh true 2>/dev/null || die "роутер недоступен по ssh ($HOST)"
  say "== снапшот: файлы → $dir/files.tgz"
  local rc=0
  rsh 'tar -C / -czf - opt/etc/nfqws2-strategy opt/lib/nfqws2-strategy opt/lib/opkg opt/etc/init.d opt/etc/opkg opt/etc/opkg.conf opt/root opt/var/spool/cron/crontabs' \
      > "$dir/files.tgz" || rc=$?
  # GNU tar возвращает 1, если живая панель дописала файл во время чтения;
  # такой архив валиден, но 2+ — фатальная ошибка.
  [ "$rc" -le 1 ] || die "tar не отработал (код $rc)"
  chmod 600 "$dir/files.tgz"
  [ -s "$dir/files.tgz" ] || die "снапшот пустой"
  tar -tzf "$dir/files.tgz" >/dev/null 2>&1 || die "снапшот повреждён"

  say "== снапшот: состояние"
  rsh 'opkg list-installed'          > "$dir/installed.txt"           2>/dev/null
  rsh 'ndmc -c "show running-config"' > "$dir/ndmc-running-config.txt" 2>/dev/null
  rsh 'iptables-save'                > "$dir/iptables.txt"            2>/dev/null
  rsh 'ip -o link show'              > "$dir/links.txt"               2>/dev/null
  rsh 'uptime; df -h /opt'           > "$dir/host.txt"                2>/dev/null

  version="$(awk '/nfqws2-strategy-compact/{print $3; exit}' "$dir/installed.txt")"
  cat > "$dir/manifest.json" <<JSON
{
  "ts": "$ts",
  "host": "$HOST",
  "panel_version": "${version:-unknown}",
  "files_sha256": "$(sha256sum "$dir/files.tgz" | awk '{print $1}')",
  "files_bytes": $(stat -c %s "$dir/files.tgz"),
  "workspace_head": "$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
}
JSON
  chmod 600 "$dir/manifest.json"
  ln -sfn "$dir" "$SNAP_ROOT/latest"
  echo "$dir"
}

latest_snapshot() {
  local link="$SNAP_ROOT/latest"
  [ -d "$link" ] || return 1
  echo "$(readlink -f "$link")"
}

snapshot_age() {
  local dir age
  dir="$(latest_snapshot)" || return 1
  age=$(( $(date +%s) - $(stat -c %Y "$dir/manifest.json" 2>/dev/null || echo 0) ))
  echo "$age"
}

cmd_list() {
  ls -1dt "$SNAP_ROOT"/*/ 2>/dev/null | head -10 | while read -r d; do
    printf '%s  %s  %s\n' "$(basename "$d")" \
      "$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['panel_version'])" "$d/manifest.json" 2>/dev/null || echo '?')" \
      "$(du -h "$d/files.tgz" 2>/dev/null | cut -f1)"
  done
}

# -------------------------------------------------------------------- verify
cmd_verify() {
  local fail=0
  _c() {
    local name="$1" cmd="$2"
    if rsh "$cmd" >/dev/null 2>&1; then printf '  ok   %s\n' "$name"
    else printf '  FAIL %s\n' "$name"; fail=1; fi
  }
  _w() {
    local name="$1" cmd="$2"
    if rsh "$cmd" >/dev/null 2>&1; then printf '  ok   %s\n' "$name"
    else printf '  WARN %s (внешний сервис недоступен — не блокирует изменение)\n' "$name"; fi
  }
  echo "== verify ($HOST)"
  _c "WAN: ping 1.1.1.1" \
     'ping -c 2 -W 3 1.1.1.1 >/dev/null 2>&1'
  _c "DNS: nslookup ya.ru 127.0.0.1" \
     'nslookup ya.ru 127.0.0.1 >/dev/null 2>&1'
  # Панель поднимается несколько секунд после рестарта (особенно под нагрузкой).
  _c "панель :8090 = 200" \
     'i=0; while [ $i -lt 30 ]; do [ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://127.0.0.1:8090/)" = 200 ] && exit 0; sleep 2; i=$((i+1)); done; exit 1'
  _w "LLM-прокси ${N2S_LLM_PROXY:-9router.pxbt.app} достижим" 'test "$(curl -s -o /dev/null -w "%{http_code}" --max-time 15 https://${N2S_LLM_PROXY:-9router.pxbt.app}/)" != 000'  # machine-scan: allow 9router.pxbt.app
  _c "UAPI amneziawg-сокеты на месте" \
     'ls /var/run/amneziawg/*.sock >/dev/null 2>&1'
  _c "интерфейсы nwg* на месте" \
     'ip -o link show | grep -q nwg'
  return $fail
}

# ---------------------------------------------------------------------- plan
cmd_plan() {
  local why="" cmd=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --why) why="${2:-}"; shift 2 ;;
      --cmd) cmd="${2:-}"; shift 2 ;;
      *) die "неизвестный аргумент: $1" ;;
    esac
  done
  local dir age
  echo "=== ПЛАН ИЗМЕНЕНИЯ НА ЖИВОМ РОУТЕРЕ ($HOST)"
  echo "класс:      C (код на роутере)"
  echo "зачем:      ${why:-<не указано>}"
  echo "команда:    ${cmd:-<не указана>}"
  echo "снапшот:    $(latest_snapshot 2>/dev/null || echo 'нет — будет снят перед apply')"
  age="$(snapshot_age 2>/dev/null || echo '')"
  [ -n "$age" ] && echo "возраст:    ${age}s (максимум ${MAX_AGE}s)"
  echo "откат:      tar-снапшот на роутере $RDIR/files.tgz + n2s-deadman.sh, grace ${GRACE}s"
  echo "эмуляция:   НЕ покрыто: Keenetic/mipsel (init.d, ndmc, awg/UAPI) —"
  echo "            покрыто только на OpenWrt-стенде; см. docs/change-safety.md §2"
  echo "наблюдение: 24 часа после подтверждения (watchdog)"
}

# --------------------------------------------------------------------- apply
cmd_apply() {
  local class="" why="" cmd="" grace="$GRACE"
  while [ $# -gt 0 ]; do
    case "$1" in
      --class) class="${2:-}"; shift 2 ;;
      --why)   why="${2:-}";   shift 2 ;;
      --cmd)   cmd="${2:-}";   shift 2 ;;
      --grace) grace="${2:-}"; shift 2 ;;
      *) die "неизвестный аргумент: $1" ;;
    esac
  done
  [ "$class" = "C" ] || die "apply разрешён только для класса C (получено '${class}'); D/E — только владелец"
  [ -n "$why" ] || die "нужен --why (зачем это изменение)"
  [ -n "$cmd" ] || die "нужен --cmd (что выполнить на роутере)"
  [ -x "$DEADMAN" ] || die "нет $DEADMAN"

  say "== 1/5 проверка здоровья ДО изменения"
  cmd_verify || die "роутер нездоров ДО изменения — apply отменён"

  say "== 2/5 снапшот"
  local snap; snap="$(cmd_snapshot)" || die "снапшот не снят"
  [ -f "$snap/files.tgz" ] || die "снапшот без files.tgz"

  say "== 3/5 взвод dead-man (откат после $(date -u -d @"$(( $(date +%s) + grace ))" +%FT%TZ))"
  rsh "mkdir -p $RDIR && chmod 700 $RDIR" || die "не создан $RDIR"
  "${SSH[@]}" "cat > $RDIR/files.tgz" < "$snap/files.tgz" || die "снапшот не передан на роутер"
  "${SSH[@]}" "cat > /opt/root/n2s-deadman.sh" < "$DEADMAN" || die "deadman не установлен"
  rsh "chmod 755 /opt/root/n2s-deadman.sh; rm -f $RDIR/rolledback"
  rsh "grep -q 'n2s-deadman' /opt/var/spool/cron/crontabs/root 2>/dev/null || echo '* * * * * /opt/root/n2s-deadman.sh' >> /opt/var/spool/cron/crontabs/root"
  rsh "echo $(( $(date +%s) + grace )) > $RDIR/deadline"

  say "== 4/5 применяю: $cmd"
  local rc=0
  rsh "$cmd" || rc=$?

  say "== 5/5 verify после изменения (rc=$rc)"
  if [ "$rc" -eq 0 ] && cmd_verify; then
    rsh "rm -f $RDIR/deadline"
    say "ПОДТВЕРЖДЕНО: dead-man снят"
    record_change "$why" "$cmd" "$snap" "ok"
    return 0
  fi

  say "ОТКАТ: rc=$rc, verify не прошёл — восстанавливаю снапшот"
  rsh "sh /opt/root/n2s-deadman.sh --force" >&2 2>&1 || say "не удалось запустить deadman по ssh (сработает по таймеру)"
  record_change "$why" "$cmd" "$snap" "rolled-back"
  return 1
}

record_change() {
  local why="$1" cmd="$2" snap="$3" result="$4"
  local dir="$ROOT/agents/memory/changes"
  mkdir -p "$dir"
  local f="$dir/$(date -u +%Y%m%d-%H%M%S)-router.md"
  cat > "$f" <<REC
# Изменение на роутере $HOST

- **Когда:** $(date -u +%FT%TZ)
- **Результат:** $result
- **Зачем:** $why
- **Команда:** \`$cmd\`
- **Снапшот:** $snap (manifest.json рядом)
- **Откат:** $RDIR/files.tgz на роутере, grace ${GRACE}s
- **Не покрыто эмуляцией:** Keenetic/mipsel (см. docs/change-safety.md §2)
- **Наблюдение:** 24 часа, роль watchdog
REC
  say "запись: $f"
}

cmd_rollback() {
  say "== принудительный откат"
  rsh "sh /opt/root/n2s-deadman.sh --force" || die "откат не выполнен (нет связи с роутером?)"
  cmd_verify
}

usage() {
  sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
}

[ $# -ge 1 ] || { usage; exit 2; }
sub="$1"; shift
case "$sub" in
  snapshot) cmd_snapshot ;;
  verify)   cmd_verify ;;
  plan)     cmd_plan "$@" ;;
  apply)    cmd_apply "$@" ;;
  rollback) cmd_rollback ;;
  list)     cmd_list ;;
  -h|--help|help) usage ;;
  *) die "неизвестная подкоманда: $sub" ;;
esac
