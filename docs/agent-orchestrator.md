# Оркестратор как процесс в репозитории

Роль `agents/roles/orchestrator.md`: наблюдает за конвейером, ставит и
переделывает задачи, принимает результат, разбирает причины деградации и меняет
процесс (постановки, роли, уроки, скрипты). Код фич не пишет.

## Команды

```sh
python3 scripts/agent/orchestrator.py status      # треды t3, открытые PR, agent:queue
python3 scripts/agent/orchestrator.py audit       # находки деградации, exit 1 если есть
python3 scripts/agent/orchestrator.py audit --json
python3 scripts/agent/orchestrator.py report      # markdown для владельца/issue STATUS
python3 scripts/agent/orchestrator.py delegate --title "Заголовок" --task agents/tasks/<slug>.md
```

- `--project` (или `N2S_T3_PROJECT`) — id проекта t3, по умолчанию
  `1e0ea8e9-311e-47fa-be49-cfee249e1801`.
- `status`/`audit` используют `t3 thread list --project ... --json`,
  `gh pr list --state open ...`, `gh issue list --label agent:queue ...`.
  Путь к `t3` берётся из `PATH`, иначе — последняя версия в
  `/root/.t3/runtime/versions/`.
- `audit`/`report` читают исходы из `N2S_STATE/outcomes.jsonl`
  (по умолчанию `/mnt/data/n2s-lab/agent-state/outcomes.jsonl`); нет файла —
  пустой список, не ошибка.
- `delegate` вызывает `t3 thread start <project> --provider claudeAgent --model
  claude-opus-5-5 --title T -`, текст задачи передаётся только через stdin.
  Штатная модель — только `claude-opus-5-5`; другая допускается лишь явным
  `--model` и печатает предупреждение.

## Что считается деградацией (пороги = константы `scripts/agent/orchestrator.py`)

| Код | Признак | Порог/условие | Severity |
|---|---|---|---|
| `thread_failed` | тред t3 в статусе `failed` | статус | blocker |
| `thread_no_items` | тред не завёлся | `itemCount < 5` (включая 0) | warn |
| `thread_no_pr` | продуктивный тред без PR | `completed`/`running`, `itemCount >= 5`, нет PR | warn |
| `thread_stale_running` | длинный хвост | `running` и `updatedAt` старше 30 мин | warn |
| `pr_stale` | PR висит | открыт > 2 ч | blocker |
| `outcome_repeat` | повтор класса отказа | `ok=false` с одним `reason` ≥ 2 раз (одиночные причины тоже) | warn |

Пороги переопределяются флагами `audit`/`report`: `--pr-stale-hours`,
`--running-stale-min`, `--min-items`, `--repeat-min`, `--outcomes`.
`audit` возвращает 0 при отсутствии находок и 1 при наличии; `--json` даёт
`{"generated_at", "findings": [...], "summary"}`. Недоступный источник (rc≠0,
не-JSON, ошибка чтения) не превращается в «пусто»: `status`/`audit`/`report`
пишут `источник недоступен: <name>` и завершаются кодом 2 (отсутствие файла
`outcomes.jsonl` по-прежнему означает пустой список).

## Ритм запуска

- каждые 10–15 минут (рядом с тиком пула `scripts/agent/autonomy.py tick`);
- после завершения треда или закрытия/мержа PR;
- вручную перед разбором эскалаций и постановкой новой задачи.

## Чем лечим

| Находка | Действие процесса |
|---|---|
| `thread_failed`, `outcome_repeat` | разобрать причину; поправить постановку/роль/урок (`agents/memory/lessons.md`) или скрипт конвейера |
| `thread_no_items`, `thread_no_pr` | переформулировать задачу (контекст, `allowed_paths`, критерий готовности) и делегировать заново |
| `thread_stale_running`, `pr_stale` | выяснить блокер (CI, ревью, конфликт), снять/переставить задачу, эскалировать владельцу если нужен контракт |
| `pr_stale` с красным CI | не чинить руками: вернуть задачу в очередь с описанием падения |

## Как делегировать

```sh
python3 scripts/agent/orchestrator.py delegate \
  --title "Короткий заголовок задачи" \
  --task agents/tasks/<slug>.md
```

Файл задачи должен существовать и быть непустым; `delegate` печатает `id`,
`link`, `project`, `model`. Модель по умолчанию `claude-opus-5-5`; для другой
нужен явный `--model <slug>` и предупреждение не игнорировать. Связанные правила
— `AGENTS.md`, `docs/contracts.md`, `docs/agent-autonomy.md`, `agents/README.md`.
