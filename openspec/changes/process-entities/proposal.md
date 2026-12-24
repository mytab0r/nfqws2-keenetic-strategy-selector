# Change: process-entities — сущности процесса из спек и синхронизация GitHub

## Зачем

Работа должна начинаться со спек: `openspec/changes/*` → milestone → epic → story →
task, приоритеты и привязка к релизу; GitHub отражает план, а не заменяет его.
Нужна прозрачная связь issue ↔ spec ↔ PR ↔ thread_id ↔ релиз для ретроспектив.

## Что меняется

- Модель сущностей и таксономия (type/priority/severity/area) без новых FSM-состояний;
  `docs/process-model.md`, C23 в `docs/contracts.md`, ADR 0007.
- `scripts/agent/sync_entities.py` + тесты: spec → issues/labels/milestones/связи,
  managed-блок, Projects best-effort с деградацией без scope `project`.
- `queue_issue.py`: находки аудита получают `type:bug|chore`, `priority:*`, `severity:*`.
- `runner.py`: `thread_id` в outcomes; timeline в `$N2S_STATE`.
- `entities.yml` (push n2s по openspec + dispatch).
- `PROJECT.md` §11 «Как принимаем решения» + ссылка из `AGENTS.md`.
- Эскалация `agents/escalations/E-process-entities.md` на scope `project`.

## Рассмотренные варианты

- GitHub как источник истины — отклонён: план должен версионироваться и рецензироваться PR.
- Внешняя БД/дашборд — отклонён: дублирование и «на будущее».
- Обязательный Projects с автосозданием проекта — отклонён: токен без `project`,
  создание проекта — решение владельца.
- Spec → entities + managed-блок (принят): идемпотентно, ручные заметки сохраняются.
