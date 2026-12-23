# E-openspec-next-rust-awg-engine-1-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-23
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-rust-awg-engine-1-1.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: агент не указал `TEST_CMD: <команда теста>`. Ветка `task/openspec-next-rust-awg-engine-1-1` запушена, PR не открыт.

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

Доделал вручную: запустил `cargo test -p nfqws2-awg-profile`, `cargo clippy -p nfqws2-awg-profile --all-targets -- -D warnings`, `scripts/agent/check.sh --fast` — все прошли. Тест `no_artifact_and_no_kernel_reports_none` ожидает причину «не обнаружен» при detected=false, artifact=None, kernel=false — в коде порядок проверок даёт именно её (сначала проверяется !detected). PR открыт вручную с `TEST_CMD: cargo test -p nfqws2-awg-profile`.
