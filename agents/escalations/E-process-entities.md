# E-process-entities: scope `project` для GitHub Projects v2

STATUS: OPEN

## Что нужно

Токен `gh` на proxmox (`/opt/hermes-ops/agent.env`) имеет scopes
`gist, read:org, repo, workflow` — нет `project`/`read:project`, поэтому синхронизатор
сущностей (`scripts/agent/sync_entities.py`) работает в деградации (issues, labels,
milestones, связи — да; Projects v2 — пропуск с предупреждением).

## Что сделать владельцу (одно из)

1. На proxmox: `gh auth refresh -h github.com -s project` (device flow, код покажет CLI),
   затем положить обновлённый токен туда же, где лежит текущий (имя переменной не меняется).
2. Либо создать PAT с теми же правами + `project` и обновить значение в том же файле.

После этого задать `N2S_PROJECT_NUMBER` (номер проекта GitHub Projects v2, куда
отражать сущности) в окружении/секретах. Значение в репозиторий не коммитить.
Конвейер не блокируется: PR `task/process-entities` уже даёт issues/labels/milestones.
