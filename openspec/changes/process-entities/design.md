# Design: process-entities

## Рассмотренные варианты

| Вариант | Решение |
|---|---|
| GitHub issues/Projects как истина | отклонён — план в spec, PR-ревью |
| Внешняя БД/дашборд | отклонён — дублирование, YAGNI |
| Обязательный Projects-шаг | отклонён до выдачи scope; деградация + `--require-project` |
| Spec → entities + `<!-- n2s:managed -->` блок | принят |

## Модель

- Epic = `openspec/changes/<slug>`; story = `## ...` (в т.ч. «Фаза N»); task = `- [ ] N.M ...`.
- ID: `slug`, `slug/N`, `slug/N.M`. Маркер в managed-блоке.
- Labels: `type:*`, `priority:P0..P3` (из `{priority:...}`, default P2), `area:*`
  из `{area:...}`; severity для bug. FSM состояний не меняется.
- Milestone = `release: X.Y.Z` из `proposal.md`; нет поля — milestone не ставим.
- Sync (`sync_entities.py`): dry-run по умолчанию, `--apply`; create/update/close/reopen;
  `Refs #N` в PR; `type:obsolete` при исчезновении; Projects через `N2S_PROJECT_NUMBER`.
- thread_id: `N2S_THREAD_ID` → `outcomes.jsonl`; timeline `$N2S_STATE/timeline.jsonl`.
