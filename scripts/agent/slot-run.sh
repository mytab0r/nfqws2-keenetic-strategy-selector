#!/bin/sh
# Слот пула агентов: один слот = одна задача.
# Держит flock на время работы (супервизор по нему видит занятость),
# запускает раннер в отдельном git worktree и разводит метки по исходу.
#
#   scripts/agent/slot-run.sh <slot> <issue>
SLOT="$1"; ISSUE="$2"
REPO="${N2S_REPO:-/mnt/data/n2s-lab/src}"
STATE="${N2S_STATE:-/mnt/data/n2s-lab/agent-state}"
LOG="${N2S_SLOT_LOG:-/var/log/n2s-agent-slot-$SLOT.log}"
ATTEMPTS_CAP="${N2S_ATTEMPTS_CAP:-3}"
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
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

# Блокер: агент или предусловие не сдались за ATTEMPTS_CAP попыток — снимаем
# задачу с очереди и поднимаем эскалацию, иначе она крутится вечно.
block() {
  gh issue edit "$ISSUE" --remove-label agent:queue --remove-label agent:wip \
     --add-label escalation >> "$LOG" 2>&1
  gh issue comment "$ISSUE" --body "Слот $SLOT: задача снята с очереди после $1 попыток (rc=$rc). Нужен разбор владельцем. Лог: \`$LOG\`." >> "$LOG" 2>&1
  rm -f "$STATE/attempts/$ISSUE"
}

case "$rc" in
  0)  gh issue edit "$ISSUE" --remove-label agent:queue --remove-label agent:wip >> "$LOG" 2>&1
      rm -f "$STATE/attempts/$ISSUE" ;;
  2)  gh issue edit "$ISSUE" --remove-label agent:wip --add-label agent:waiting-review >> "$LOG" 2>&1 ;;
  1)  gh issue edit "$ISSUE" --remove-label agent:wip >> "$LOG" 2>&1
      block 1 ;;
  # 3 = предусловие не выполнено (грязное дерево, ветка занята, worktree не создан):
  # метку agent:queue НЕ снимаем — задача терялась навсегда (issue #18).
      # Но и вечно крутить нельзя: счётчик попыток → эскалация.
  3)  gh issue edit "$ISSUE" --remove-label agent:wip >> "$LOG" 2>&1
      n=$(cat "$STATE/attempts/$ISSUE" 2>/dev/null || echo 0); n=$((n+1))
      echo "$n" > "$STATE/attempts/$ISSUE"
      [ "$n" -ge "$ATTEMPTS_CAP" ] && block "$n" ;;
  *)  gh issue edit "$ISSUE" --remove-label agent:wip >> "$LOG" 2>&1 ;;
esac
# прибрать за слотом
git -C "$REPO" worktree prune >> "$LOG" 2>&1
rm -f "$STATE/slots/slot-$SLOT.json"
say "готово"
