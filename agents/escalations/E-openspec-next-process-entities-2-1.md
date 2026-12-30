# E-openspec-next-process-entities-2-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED      <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-30
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-process-entities-2-1.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `scripts/agent/red_green.sh` не доказал red→green. Ветка `task/openspec-next-process-entities-2-1` запушена, PR не открыт.

## Почему это важно

Автоматический прогон не смог доказать исправление.

## Варианты

1. Доделать вручную и открыть PR
2. Пересмотреть пакет задачи (planner)

## Нужно от владельца / planner

Выбрать: доделать вручную или пересмотреть пакет

## Как закрыть

`STATUS: RESOLVED` + запись в `agents/memory/decisions/` (что решено и почему) +
обновление исходного пакета задачи или его закрытие.
Открытая эскалация — сигнал владельцу/planner; она НЕ блокирует конвейер: агент продолжает остальную работу и другие задачи.

## Решение

Вариант 1: пункт 2.1 доделан вручную (ветка task/openspec-next-process-entities-2-1, коммит 58dcdc5):
- `scripts/agent/sync_entities.py`: добавлена `project_fields()` (Status Todo/Done, Priority/Severity из labels, Epic/Story из parent), `add_to_project` заполняет поля Projects v2 best-effort (без scope `project` / без совпадения имён полей — пропуск, sync не прерывается), `apply_ops` передаёт `project_fields(ent)` вместо `{}`.
- `scripts/agent/tests/test_sync_entities.py`: добавлен тест `test_project_fields`.
- `agents/evidence/openspec-next-process-entities-2-1.json`: red→green подтверждён (на базе 582f84f AttributeError project_fields rc=1, с фиксом 58dcdc5 rc=0, weak=null).
- PR открыт в `n2s`, `Closes #344`.
