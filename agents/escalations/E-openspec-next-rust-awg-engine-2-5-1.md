# E-openspec-next-rust-awg-engine-2-5-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-29
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-rust-awg-engine-2-5-1.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: агент не указал `TEST_CMD: <команда теста>`. Ветка `task/openspec-next-rust-awg-engine-2-5-1` запушена, PR не открыт.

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

Доделал вручную: ветка `task/openspec-next-rust-awg-engine-2-5-1` перебазирована на `origin/n2s`, PR открыт с `TEST_CMD: cd rust && cargo test --locked -p nfqws2-awg-profile --test preflight_engine_present`. Проверено: `python3 scripts/test-compact-feed.py` (32 OK), `cargo test --locked -p nfqws2-awg-profile --test preflight_engine_present` (2 passed), `scripts/agent/check.sh --fast` зелёный. Доказательство red→green — `agents/evidence/openspec-next-rust-awg-engine-2-5-1.json`.
