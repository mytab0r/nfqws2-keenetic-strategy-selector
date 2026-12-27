# E-openspec-next-rust-awg-engine-2-1-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-27
- **Кто поднял:** runner/verifier
- **Связанная задача:** openspec/changes/rust-awg-engine/tasks.md (2.1.1)

## Что не сошлось

Факт: агент не изменил ни одного файла. Ветка `task/openspec-next-rust-awg-engine-2-1-1` запушена, PR не открыт.

## Почему это важно

Автоматический прогон не смог доказать исправление.

## Какое решение принято

Решено вручную: создан `rust/awg-engine/Cargo.toml` + `src/main.rs` (CLI с `-f/--config`, `--socket`, позиционный iface), проставлен `[x]` на 2.1.1 в `tasks.md`, добавлена запись в `CHANGELOG.md`, создан `agents/evidence/openspec-next-rust-awg-engine-2-1-1.json` с подтверждением RED→GREEN, закрыта эскалация, создан ADR `0010-awg-engine-cli.md`. Задача 2.1.1 завершена, задачи 2.1.2+ не в области ответственности (минимум 2.1.1).
