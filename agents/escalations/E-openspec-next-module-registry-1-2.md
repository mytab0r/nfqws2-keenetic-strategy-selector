# E-openspec-next-module-registry-1-2: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED      <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-31
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-module-registry-1-2.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `claude` превысил таймаут 2400 с. Ветка `task/openspec-next-module-registry-1-2` запушена, PR не открыт.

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

Вариант 1: пункт 1.2 доведён вручную в этом же PR (ветка `task/modreg12-finish`):
- `find_binary` ищет только в `module.paths` (whitelist `TRUSTED_PATHS`), поиск по глобальному PATH убран; тесты поправлены (`find_binary_ignores_global_path`).
- Добавлена детекция версии установленного фид-пакета через `opkg status` / `apk info` с швом `package_version_cmd(manager, apk, pkg)` для юнит-теста; `packages::find_manager` переиспользуется; при отсутствии пакета/менеджера — `None`, без паники.
- `is_newer` убрана как дубликат `is_newer_version` из `update/compact.rs` (перенесена в `pub(crate) update::is_newer_version` в `update.rs`), `state.rs` вызывает `update::is_newer_version`.
- Убраны повторные `#[allow(dead_code)]` и импорты `REGISTRY`/`parse_mihomo_version` с верхнего уровня — они нужны только тестам, перенесены в `mod tests`.
- Тесты покрывают: `absent` (нет бинаря), `disabled`, `error` (не-ELF), `unknown` (ELF есть, версия не парсится), `ready` (версия совпадает с фидом), `update_available` (фид новее), `find_binary` в `paths` / отсутствует / игнорирует PATH; `package_version_cmd` для apk/opkg / не установлен.
- `scripts/agent/check.sh --fast` и полный `scripts/agent/check.sh` зелёные; `cargo test --locked -p nfqws2-strategy modules::` зелёный без предупреждений.
Задача 1.2 в `tasks.md` остаётся отмеченной `[x]`.
