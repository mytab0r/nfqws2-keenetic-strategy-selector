# E-openspec-next-module-registry-3-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-31
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-module-registry-3-1.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `scripts/agent/red_green.sh` не доказал red→green. Ветка `task/openspec-next-module-registry-3-1` запушена, PR не открыт.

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

## Решение (2026-12-31)

Причина слабого evidence — `grep -q` в `TEST_CMD` подавлял вывод, оба лога пусты.
Код задачи 3.1 уже в ветке; `TEST_CMD` заменён на `grep '1 passed'`, `red_green.sh` подтвердил RED→GREEN. Правило обновлено в `agents/memory/lessons.md` L-051.
