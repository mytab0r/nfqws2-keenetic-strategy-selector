# E-openspec-next-bug-reporting-2-1: автоматический прогон не прошёл проверку

- **STATUS:** OPEN            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-26
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-bug-reporting-2-1.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `scripts/agent/check.sh --fast` красный; лог `agents/evidence/openspec-next-bug-reporting-2-1.agent-log.json`. Ветка `task/openspec-next-bug-reporting-2-1` запушена, PR не открыт.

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
