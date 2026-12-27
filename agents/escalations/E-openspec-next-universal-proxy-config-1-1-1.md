# E-openspec-next-universal-proxy-config-1-1-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-27
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-universal-proxy-config-1-1-1.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: агент не указал `TEST_CMD: <команда теста>`. Ветка `task/openspec-next-universal-proxy-config-1-1-1` запушена, PR не открыт.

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

Доделано вручную (вариант 1) и открыт PR.

Проверено командами:
- `scripts/agent/check.sh --fast` — зелёный (гигиена, аудит, агентские тесты 189 OK).
- `scripts/agent/check.sh` (полный) — в прогоне.
- `scripts/agent/red_green.sh --task openspec-next-universal-proxy-config-1-1-1 --cmd 'cargo test --locked -p nfqws2-strategy -- mihomo_apply_error_redacts_private_key | grep -q "1 passed"' --base origin/n2s` — RED→GREEN подтверждён (agents/evidence/openspec-next-universal-proxy-config-1-1-1.json, weak: null).
- `cargo test --locked -p nfqws2-mihomo -p nfqws2-strategy` — 31 + 471 + 2 теста OK (5/5 стабильно, флэк устранён).
- `scripts/agent/review.py --slug openspec-next-universal-proxy-config-1-1-1 --base origin/n2s --skip-contract-check` — APPROVE.

Ветка: `task/openspec-next-universal-proxy-config-1-1-1` (HEAD 41763df,	push в origin). PR создаётся в `n2s` (base `n2s`), без force-push, без трогания PR #321 (mihomo подписки).
