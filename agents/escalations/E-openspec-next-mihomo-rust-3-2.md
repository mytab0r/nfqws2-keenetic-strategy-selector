# E-openspec-next-mihomo-rust-3-2: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-25
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-mihomo-rust-3-2.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: агент не изменил ни одного файла. Ветка `task/openspec-next-mihomo-rust-3-2` запушена, PR не открыт.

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

## Решение (2026-12-25)

Пункт 3.2 выполнен: hooks mihomo (ip rule/nft) добавлены в план
(ADR `agents/memory/decisions/0009-mihomo-hooks.md`), задача отмечена `[x]`
в `openspec/changes/mihomo-rust/tasks.md`, закрыто unit-тестами
`mihomo_target_tests`.
