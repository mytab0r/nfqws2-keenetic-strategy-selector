#!/usr/bin/env bash
# Доказательство «сначала красный, потом зелёный».
#
#   scripts/agent/red_green.sh --task <slug> --cmd '<тестовая команда>' [--base origin/n2s]
#
# 1. Поднимает отдельный worktree на базе (без фикса) и гоняет тест → он ОБЯЗАН упасть.
# 2. Гоняет тот же тест в текущем дереве (с фиксом) → он ОБЯЗАН пройти.
# 3. Пишет agents/evidence/<slug>.json. Без красного результата доказательства нет.
#
# Переменные: RG_TIMEOUT (сек, по умолчанию 1800), BASE.
set -uo pipefail

TASK=""; CMD=""; BASE="${BASE:-origin/n2s}"; TIMEOUT="${RG_TIMEOUT:-1800}"
while [ $# -gt 0 ]; do
  case "$1" in
    --task) TASK="$2"; shift 2 ;;
    --cmd)  CMD="$2"; shift 2 ;;
    --base) BASE="$2"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "неизвестный аргумент: $1" >&2; exit 2 ;;
  esac
done
[ -n "$TASK" ] && [ -n "$CMD" ] || { echo "нужны --task и --cmd" >&2; exit 2; }

ROOT="$(git rev-parse --show-toplevel)"; cd "$ROOT" || exit 1
command -v git >/dev/null || { echo "нужен git" >&2; exit 2; }

. "$ROOT/scripts/agent/cargo-target.sh"
BASE_REV="$(git merge-base "$BASE" HEAD 2>/dev/null || git rev-parse HEAD~1)"
HEAD_REV="$(git rev-parse HEAD)"
# Стабильный путь: target-каталог привязан к пути worktree, иначе красный
# прогон каждый раз собирает всё с нуля.
WORK="${N2S_RG_WORK:-$(dirname "$ROOT")/rg-base-$(basename "$ROOT")}"
LOGS="$(mktemp -d "${TMPDIR:-/tmp}/rg-logs-XXXXXX")"

cleanup() { git worktree remove --force "$WORK" >/dev/null 2>&1; rm -rf "$WORK" "$LOGS"; }
trap cleanup EXIT

echo "== красный прогон (без фикса, $BASE_REV)"
rm -rf "$WORK"; git worktree prune
git worktree add --detach "$WORK" "$BASE_REV" >/dev/null 2>&1 || { echo "не удалось создать worktree на $BASE_REV" >&2; exit 2; }
( cd "$WORK" && CARGO_TARGET_DIR="$(cargo_target_for "$WORK")" timeout "$TIMEOUT" bash -lc "$CMD" ) >"$LOGS/red.log" 2>&1
RED_RC=$?
echo "   rc=$RED_RC (ожидается != 0)"

echo "== зелёный прогон (с фиксом, $HEAD_REV)"
( cd "$ROOT" && CARGO_TARGET_DIR="$(cargo_target_for "$ROOT")" timeout "$TIMEOUT" bash -lc "$CMD" ) >"$LOGS/green.log" 2>&1
GREEN_RC=$?
echo "   rc=$GREEN_RC (ожидается 0)"

RED_FAILED=false; [ "$RED_RC" -ne 0 ] && RED_FAILED=true
GREEN_PASSED=false; [ "$GREEN_RC" -eq 0 ] && GREEN_PASSED=true

# Слабое доказательство: rc формально сходится, а тест ничего не проверял.
#  - зелёный прогон без единого теста (cargo: "running 0 tests" / "0 passed");
#  - красный и зелёный логи совпадают → rc красного дала обвязка команды, не тест.
WEAK=""
if grep -qE "running 0 tests|test result: ok\. 0 passed" "$LOGS/green.log" 2>/dev/null; then
  WEAK="зелёный прогон без тестов (0 passed)"
fi
if [ -z "$WEAK" ] && cmp -s "$LOGS/red.log" "$LOGS/green.log"; then
  WEAK="логи красного и зелёного совпадают — тест не зависит от фикса"
fi

mkdir -p agents/evidence
JSON="agents/evidence/${TASK}.json"
json_str() { python3 -c 'import json,sys;print(json.dumps(sys.stdin.buffer.read().decode("utf-8","replace")))'; }
CMD_JSON=$(printf '%s' "$CMD" | json_str)
RED_TAIL=$(tail -5 "$LOGS/red.log" 2>/dev/null | head -c 400 | json_str)
GREEN_TAIL=$(tail -5 "$LOGS/green.log" 2>/dev/null | head -c 400 | json_str)
WEAK_JSON=$([ -n "$WEAK" ] && printf '%s' "$WEAK" | json_str || echo null)
cat > "$JSON" <<JSON
{
  "task": "${TASK}",
  "cmd": ${CMD_JSON},
  "base_rev": "${BASE_REV}",
  "head_rev": "${HEAD_REV}",
  "red_rc": ${RED_RC},
  "green_rc": ${GREEN_RC},
  "red_failed": ${RED_FAILED},
  "green_passed": ${GREEN_PASSED},
  "red_log_tail": ${RED_TAIL},
  "green_log_tail": ${GREEN_TAIL},
  "weak": ${WEAK_JSON:-null},
  "generated_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
JSON
echo "== evidence: $JSON"

if [ -n "$WEAK" ]; then
  echo "ПРОВАЛ: доказательство слабое — $WEAK" >&2
  exit 1
fi
if [ "$RED_FAILED" = true ] && [ "$GREEN_PASSED" = true ]; then
  echo "RED→GREEN ПОДТВЕРЖДЁН"
  exit 0
fi
if [ "$RED_FAILED" != true ]; then
  echo "ПРОВАЛ: тест прошёл БЕЗ фикса — он не проверяет исправление" >&2
fi
if [ "$GREEN_PASSED" != true ]; then
  echo "ПРОВАЛ: тест не проходит С фиксом" >&2
fi
exit 1
