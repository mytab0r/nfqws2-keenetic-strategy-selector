# E-openspec-next-module-registry-4-2: автоматический прогон не прошёл проверку

- **STATUS:** OPEN            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-31
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-module-registry-4-2.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: REVIEW CHANGES:; openspec/design/architecture.md: вне allowed_paths `rust/, frontend/src/, openspec/changes/module-registry/, packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md`; openspec/design/data-model.md: вне allowed_paths `rust/, frontend/src/, openspec/changes/module-registry/, packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md`; openspec/design/map.md: вне allowed_paths `rust/, frontend/src/, openspec/changes/module-registry/, packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md`. Ветка `task/openspec-next-module-registry-4-2` запушена, PR не открыт.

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
