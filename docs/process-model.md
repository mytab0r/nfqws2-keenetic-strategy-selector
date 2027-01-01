# Модель процесса: спеки → сущности → GitHub

Один источник правды — репозиторий. GitHub (issues, labels, milestones,
Projects v2) — отражение; править план нужно в spec, не в GitHub.

## Сущности

| Сущность | Источник | GitHub |
|---|---|---|
| Milestone (релиз) | `release: X.Y.Z` в `openspec/changes/<slug>/proposal.md` | Milestone `X.Y.Z` |
| Epic | `openspec/changes/<slug>/` | issue `[epic] <slug>`, `type:epic` |
| Story | раздел `## ...` с задачами в `tasks.md` | issue `[story] ...`, `type:story`, Epic: #N |
| Task | пункт `- [ ] N.M ...` в `tasks.md` | issue `[task] ...`, `type:task`, Story: #N |
| Bug | report/находка (см. ниже) | issue `type:bug`, `severity:*`, `priority:*` |

- Машинная привязка — скрытый маркер `<!-- n2s:entity kind=... slug=... key=... -->`
  внутри управляемого блока `<!-- n2s:managed:start -->...<!-- n2s:managed:end -->`.
  Текст вне блока (ручные заметки) sync сохраняет.
- Task-issue закрывается sync только при `[x]` в spec. Story закрывается, когда
  `[x]` у всех её задач, epic — когда `[x]` у всех задач change. Разделы `## ...`
  без задач сущностями не считаются. PR пишут `Refs #N`, не `Closes #N`. Ручное
  закрытие — не выполнение задачи.
- Аннотации планирования в строке task: `{priority:P1, area:rust}` (опции:
  priority P0–P3, area rust/awg/ui/ci/process/geo/dns/other). По умолчанию
  `priority:P2`. Менять план — PR в tasks.md.
- Удалённая из активного change задача получает `type:obsolete` и комментарий,
  автоматически не удаляется.

## Таксономия лейблов

- `type:epic|story|task|bug|chore`, `priority:P0..P3`, `severity:blocker|major|minor`,
  `area:<name>`, служебные `type:obsolete`, `needs:epic`.
- Состояния — ровно FSM из `agents/pipeline.yml`: `agent:queue`, `agent:wip`,
  `agent:waiting-review`, `escalation`, `status`, `security-sweep`. Новых
  state-лейблов нет.
- Projects v2 Status — проекция FSM: queue→Todo, wip→In Progress,
  waiting-review→In Review, escalation→Blocked, closed→Done.

## Синхронизатор

`scripts/agent/sync_entities.py` (stdlib; dry-run по умолчанию):
`--apply`, `--project`/`N2S_PROJECT_NUMBER`, `--require-project`.

- Идемпотентен: повторный прогон — ноль изменений; частичный сбой лечится повтором.
- Projects v2 — best-effort: без scope `project` (или `N2S_PROJECT_NUMBER`)
  шаг пропускается с предупреждением, issues/labels/milestones работают.
- Запуск: `.github/workflows/entities.yml` на push `n2s` (изменения
  `openspec/changes/**`) и вручную; локально `python3 scripts/agent/sync_entities.py --apply`.
- Токен для Projects: PAT с `project` scope (`gh auth refresh -h github.com -s project`
  на proxmox или в `/opt/hermes-ops/agent.env`). Секреты в чат не выводятся.

## Декомпозиция под локальные модели

Задача атомарна: hint ≤600 символов, явные пути файлов и конкретная
проверимая тест-команда; живые устройства помечать «только по команде
владельца». Дробление только в плоские `- [ ] X.Y.Z`, не мельче смысла.
Подзадачи получают отдельные issue через `sync_entities`. Не создавать
вложенные списки и не оставлять `[x] (разбит)`.

## Баги

- **Агенты:** `audit.py` → `queue_issue.py` создаёт issues с `type:bug|chore`,
  `priority:*`, `severity:*`. CI-падения заводятся как `type:bug` с дедупом по
  fingerprint (в плане `openspec/changes/process-entities/`).
- **Клиенты:** авто-репорт из панели/роутера — change-план
  `openspec/changes/bug-reporting/` (без секретов и приватных данных,
  consent + предпросмотр, дедуп по существующему `<!-- n2s-fingerprint: ... -->`).
- `type:bug` с `priority:P0|P1` без привязки к epic/change получает `needs:epic`
  и в `agent:queue` не попадает (сначала change-план).

## Прозрачность и ретроспективы

- `thread_id` (T3/сессия агента) пишется раннером в
  `$N2S_STATE/outcomes.jsonl` (поле `thread_id`, env `N2S_THREAD_ID`).
- Sync дописывает события create/close/reopen в `$N2S_STATE/timeline.jsonl`
  (append-only, один писатель). Связка `issue → thread_id → PR → релиз` используется
  ретроспективой (`learn.py`/`orchestrator.py`), без отдельного дашборда.
