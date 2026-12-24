# ADR 0007: Сущности процесса из спек, синхронизация в GitHub

## Контекст

Требование владельца: работа начинается со спек (`openspec/changes/*`), из них
получаются milestone → epic → story → task, приоритеты и релиз; баги — от агентов
и клиентов; всё отражено в GitHub (issues/labels/milestones/Projects v2) с
прозрачной историей `thread_id → issue → PR → релиз`. Токен gh без scope `project`.

## Рассмотренные варианты

- **GitHub как источник истины (issues/Projects)** — отклонён: Планы должны
  рецензироваться и версионироваться в PR; GitHub даёт ручные списки-дубли.
- **Отдельная внешняя БД/дашборд** — отклонён: дублирование репозитория и
  «дашборд на будущее»; всё уже есть в spec/tasks/issue/evidence.
- **Projects как обязательный шаг** — отклонён на старте: токен без scope
  `project`; синхронизатор деградирует до issues/labels/milestones, Projects
  включается при появлении scope (`N2S_PROJECT_NUMBER`).
- **Spec → сущности + управляемый блок в issue (принято):** источник — repo;
  машинный маркер `<!-- n2s:entity ... -->`; ручной текст сохраняется; sync
  идемпотентен.

## Решение

- `scripts/agent/sync_entities.py`, workflow `entities.yml`, таксономия
  `type/priority/severity/area` без новых FSM-состояний, `docs/process-model.md`, C23.
- Дедуп багов переиспользует `issue-triage.yml` (`n2s-fingerprint`).
- `thread_id` — в `outcomes.jsonl`, события — в `$N2S_STATE/timeline.jsonl`.
- Баг-репорт клиентов — change-план `openspec/changes/bug-reporting/` (не код).
- Защищённые пути (`docs/`, `scripts/agent/`, `.github/workflows/`) изменены
  главной сессией по мандату владельца.

## Последствия

- До выдачи scope `project` Projects-шаг пропускается; остальное работает сразу.
- Закрытие task-issue определяет spec (`[x]`), PR пишут `Refs #N`.
