# E-openspec-next-module-registry-1-3: автоматический прогон не прошёл проверку

- **STATUS:** OPEN            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-31
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-module-registry-1-3.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: REVIEW CHANGES:; openspec/changes/module-registry/tasks.md: вне allowed_paths `rust/, frontend/src/, openspec/changes/module-registry/, packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md`; rust/panel/src/modules/mod.rs: вне allowed_paths `rust/, frontend/src/, openspec/changes/module-registry/, packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md`; rust/panel/src/modules/storage.rs: вне allowed_paths `rust/, frontend/src/, openspec/changes/module-registry/, packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md`; rust/panel/src/packages.rs: вне allowed_paths `rust/, frontend/src/, openspec/changes/module-registry/, packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md`; scripts/agent/autonomy.py: вне allowed_paths `rust/, frontend/src/, openspec/changes/module-registry/, packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md`; scripts/agent/tests/test_storage_hygiene.py: вне allowed_paths `rust/, frontend/src/, openspec/changes/module-registry/, packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md`. Ветка `task/openspec-next-module-registry-1-3` запушена, PR не открыт.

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
