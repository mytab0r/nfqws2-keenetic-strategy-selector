# E-openspec-next-rust-awg-engine-3-1-2: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-29
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-rust-awg-engine-3-1-2.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `claude` превысил таймаут 2400 с. Ветка `task/openspec-next-rust-awg-engine-3-1-2` запушена, PR не открыт.

## Разрешение

В `select_engine_ordered` (`rust/awg-profile/src/runtime.rs`) добавлена проверка: если `kernel=true` и среди `occupied` есть имя `nwg*`, возвращается `EngineChoice::None` с причиной "конфликт имени с nwg*/kernel" вместо тихого fallback на `KernelModule`.
Покрыто тестами `nwg_interface_conflict_reports_engine_selection_error`,
`nwg_occupied_without_kernel_falls_through`, `kernel_without_nwg_picks_kernel_module` в
`runtime.rs` (mock Runner, без живого железа).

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
