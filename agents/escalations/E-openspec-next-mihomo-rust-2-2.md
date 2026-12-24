# E-openspec-next-mihomo-rust-2-2: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED      <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-24
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-mihomo-rust-2-2.md
- **Какое решение пересмотреть:** agents/memory/decisions/0007-mihomo-apply-api.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `claude` превысил таймаут 2400 с. Ветка `task/openspec-next-mihomo-rust-2-2` запушена, PR не открыт.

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

## Решение

Вариант 1: пункт 2.2 доделан вручную в отдельном worktree с red→green
evidence (`agents/evidence/openspec-next-mihomo-rust-2-2.json`) и PR в `n2s`;
решение по API — ADR 0007.
