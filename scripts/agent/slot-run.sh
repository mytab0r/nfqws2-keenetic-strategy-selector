#!/bin/sh
# Слот пула агентов: один слот = одна задача.
# Держит flock на время работы (супервизор по нему видит занятость),
# запускает раннер в отдельном git worktree и переводит задачу по FSM меток:
#
#   agent:queue --spawn--> agent:wip --rc=0/2--> agent:waiting-review --merge--> closed
#   agent:wip --rc=1/3--> agent:queue (attempts++, backoff) --N--> escalation
#   agent:wip --rc=4--> agent:queue (deferred: бюджет/транзиент, без попытки)
#
# Коды раннера: 0 PR создан; 1 отказ агента/гейта; 2 PR уже открыт;
# 3 предусловие не выполнено; 4 отложено (дневной бюджет).
#
#   scripts/agent/slot-run.sh <slot> <issue>
SLOT="$1"; ISSUE="$2"
REPO="${N2S_REPO:-/mnt/data/n2s-lab/src}"
STATE="${N2S_STATE:-/mnt/data/n2s-lab/agent-state}"
LOG="${N2S_SLOT_LOG:-/var/log/n2s-agent-slot-$SLOT.log}"
ATTEMPTS_CAP="${N2S_ATTEMPTS_CAP:-3}"
RETRY_BASE_MIN="${N2S_RETRY_BASE_MIN:-5}"
PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
mkdir -p "$STATE/locks" "$STATE/slots" "$STATE/attempts"
exec 9>"$STATE/locks/slot-$SLOT.lock"
flock -n 9 || exit 0
say() { echo "$(date -u +%FT%TZ) слот $SLOT: $*" >> "$LOG"; }

cd "$REPO" || exit 1
say "старт issue #$ISSUE"
N2S_SLOT="$SLOT" python3 scripts/agent/runner.py run --issue "$ISSUE" --apply --worktree \
        --model "${N2S_AGENT_MODEL:-sonnet}" >> "$LOG" 2>&1
rc=$?
say "issue #$ISSUE rc=$rc"

reset_attempts() { rm -f "$STATE/attempts/$ISSUE" "$STATE/attempts/$ISSUE.next"; }

# Retry с экспоненциальной задержкой и cap: 5, 10, 20 мин (не больше 60).
# Счётчик общий для всех отказов (rc=1/3/*), а не только rc=3.
bump_attempts() {
  n=$(cat "$STATE/attempts/$ISSUE" 2>/dev/null || echo 0)
  case "$n" in ''|*[!0-9]*) n=0 ;; esac
  n=$((n + 1))
  printf '%s\n' "$n" > "$STATE/attempts/$ISSUE"
  delay=$((RETRY_BASE_MIN << (n - 1)))
  [ "$delay" -gt 60 ] && delay=60
  echo $(( $(date +%s) + delay * 60 )) > "$STATE/attempts/$ISSUE.next"
  say "issue #$ISSUE попытка $n/$ATTEMPTS_CAP, следующая через $delay мин"
  echo "$n"
}

# Dead-letter: снять с очереди, пометить escalation, оставить след для человека.
block() {
  gh issue edit "$ISSUE" --remove-label agent:queue --remove-label agent:wip \
     --remove-label agent:waiting-review --add-label escalation >> "$LOG" 2>&1
  gh issue comment "$ISSUE" --body "Слот $SLOT: задача снята с очереди после $1 попыток (rc=$rc). Нужен разбор владельцем/planner. Лог: \`$LOG\`." >> "$LOG" 2>&1
  reset_attempts
}

case "$rc" in
  0)  gh issue edit "$ISSUE" --remove-label agent:queue --remove-label agent:wip \
        --add-label agent:waiting-review >> "$LOG" 2>&1
      reset_attempts ;;
  2)  gh issue edit "$ISSUE" --remove-label agent:queue --remove-label agent:wip \
        --add-label agent:waiting-review >> "$LOG" 2>&1
      reset_attempts ;;
  4)  # отложено: бюджет/транзиент — не тратим попытку и не крутим метку wip
      gh issue edit "$ISSUE" --remove-label agent:wip >> "$LOG" 2>&1 ;;
  1|3)
      gh issue edit "$ISSUE" --remove-label agent:wip >> "$LOG" 2>&1
      n=$(bump_attempts)
      [ "$n" -ge "$ATTEMPTS_CAP" ] && block "$n" ;;
  *)
      gh issue edit "$ISSUE" --remove-label agent:wip >> "$LOG" 2>&1
      n=$(bump_attempts)
      [ "$n" -ge "$ATTEMPTS_CAP" ] && block "$n" ;;
esac
# прибрать за слотом
git -C "$REPO" worktree prune >> "$LOG" 2>&1
rm -f "$STATE/slots/slot-$SLOT.json"
say "готово"
