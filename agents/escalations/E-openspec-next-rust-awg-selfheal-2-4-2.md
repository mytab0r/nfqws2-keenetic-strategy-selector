# E-openspec-next-rust-awg-selfheal-2-4-2: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-28
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-rust-awg-selfheal-2-4-2.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `claude` превысил таймаут 2400 с. Ветка `task/openspec-next-rust-awg-selfheal-2-4-2` запущена, PR не открыт.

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

## Доделано после таймаута

- `packaging/uninstall.sh`: добавлена функция `pre_rust_backup()` — копирует сервисные файлы пре-Rust установки (init, бинари, pid, log, компректные артефакты `.compact-repair`/`.compact-previous`) в `$PRE_RUST_ROOT/pre-rust-<ts>` (переопределяется `N2S_PRE_RUST_ROOT`; по умолчанию `/opt/root`) перед удалением. Пользовательские данные в `DATA` не попадают в бэкап и не трогаются.
- `packaging/test-uninstall-pre-rust-backup.sh`: тест бэкапа — проверка наличия всех сервисных файлов в бэкапе, отсутствия пользовательских данных в бэкапе и нетроганности `DATA`, имени каталога `pre-rust-<ts>`, работы без существующего файла, `sh -n` uninstall.sh.
- `openspec/changes/rust-awg-selfheal/tasks.md`: п. 2.4.2 помечен `[x]`.
- `CHANGELOG.md`: запись об отказе от Go-движка ссылается на 2.4.2 (бэкап и chroot-прогон).
- `agents/evidence/openspec-next-rust-awg-selfheal-2-4-2.json`: red_failed=true, green_passed=true, weak=null, self_review заполнено.
- Прогон `scripts/agent/check.sh --fast` и полный `scripts/agent/check.sh` — зелёные.
- PR #394 приведён в соответствие и готов к снимке draft.
