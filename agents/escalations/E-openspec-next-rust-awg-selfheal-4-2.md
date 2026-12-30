# E-openspec-next-rust-awg-selfheal-4-2: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-30
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-rust-awg-selfheal-4-2.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `claude` превысил таймаут 2400 с. Ветка `task/openspec-next-rust-awg-selfheal-4-2` запушена, PR не открыт.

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

- Салваж-дифф пересмотрен: откачены ошибочные замены `amneziawg-go` → `n2s-awg-engine` там, где это реально Go-путь, а не запуск движка панели: `client/legacy/takeover*.rs` (поглощение старого Go-процесса, сверка cmdline/exe), `deploy/apply.sh` и `deploy/bootstrap.rs` (VPS-установка всё ещё ставит Go-движок через `internal/services/awg/userspace-install.sh`), `runtime.rs::inspect` (разбор Go buildinfo; у Rust-бинарника его нет — оставлен compat-разбор с настоящим путём модуля `github.com/amnezia-vpn/amneziawg-go/v3`).
- `rust/config/src/paths.rs`: маркер legacy-OpenWrt распознаёт оба имени (`amneziawg-go` и `n2s-awg-engine`), compat-тест `compat.rs` покрывает оба.
- `engine_order.rs` / `runtime.rs` / `client/linux.rs`: Go-движок убран из допустимого `engine_order` и выбора движка; старые документы с `amneziawg-go` сводятся к default `["firmware","awgtun"]`.
- Тесты/комментарии под `n2s-awg-engine` поправлены в `awg-profile` и `panel/preflight.rs`.
- `scripts/agent/check.sh --fast`, `cargo test -p nfqws2-awg-profile -p nfqws2-config`, `cargo clippy --workspace --all-targets -D warnings`, `cargo fmt --check` — зелёные.
- `agents/evidence/openspec-next-rust-awg-selfheal-4-2.json` заполнено; PR открыт по ветке `task/openspec-next-rust-awg-selfheal-4-2`.
