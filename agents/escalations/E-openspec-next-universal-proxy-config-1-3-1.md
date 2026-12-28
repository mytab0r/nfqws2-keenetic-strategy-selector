# E-openspec-next-universal-proxy-config-1-3-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED        <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-28
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-universal-proxy-config-1-3-1.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `scripts/agent/red_green.sh` не доказал red→green — обвязка тестовой команды (`cargo test ... wg_conf wg_uri` — cargo не принимает два фильтра; `bash -lc` окружение не видело бинарный набор тестов) давала «0 passed» как на базе, так и с фиксом.

## Почему это важно

Автоматический прогон не мог доказать исправление, хотя сам код и тесты работали.

## Варианты

1. Доделать вручную и открыть PR (выполнено).
2. Пересмотреть пакет задачи (planner) — не требуется.

## Как закрыто

Код и тесты (`rust/mihomo/src/convert/wg_conf.rs`, `wg_uri.rs`, `mod.rs`) были реализованы ещё в аудит-коммите 14e203a. Осталось только prova: подобрана единственная cargo-команда с фильтром `wg` (вместо двух фильтров), отдельный `CARGO_TARGET_DIR=/mnt/data/caches/n2s-target-fix393` (чтобы не переиспользовать чужой артефакт), `CARGO_HOME` + абсолютный `--manifest-path` (чтобы `bash -lc` увидел 82 теста, а не 56), `cargo clean -p nfqws2-mihomo` перед прогоном (чтобы база не видела артефакт фикса). red_green подтверждён: `red_failed=true`, `green_passed=true`, `weak=null`. Evidence JSON дополнен `self_review`.

`STATUS: RESOLVED` — частичная реализация была рабочей, упала обвязка тестовой команды, исправлено. Запись в `agents/memory/decisions/` не требуется (решение выводится из репозитория: design.md/tasks.md, код не менял контрактов API).
Открытая эскалация была сигналом владельцу/planner; она НЕ блокировала конвейер.
