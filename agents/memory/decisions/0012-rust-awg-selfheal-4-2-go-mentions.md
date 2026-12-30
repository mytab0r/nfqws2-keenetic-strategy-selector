# ADR 0012: окончательное удаление Go-движка из выбора (пункт 4.2 change `rust-awg-selfheal`)

- **Статус:** принято (2026-12-30)
- **Контекст:** эскалация `E-openspec-next-rust-awg-selfheal-4-2` (автоматический прогон
  упал по таймауту). Нужно убрать упоминания `amneziawg-go` как движка из кода,
  не сломав реально работающие legacy/compat-пути.
- **Связанная эскалация:** `agents/escalations/E-openspec-next-rust-awg-selfheal-4-2.md` (RESOLVED).

## Решение

1. `engine_order` принимает только `firmware`/`awgtun`; `ENGINE_GO` удалён,
   `select_engine_ordered` и `start_router` не матчат Go-движок. Старый
   `engine_order` с `amneziawg-go` невалиден и заменяется default.
2. Не меняем имена в путях, которые физически работают с Go-бинарником:
   legacy handoff (`client/legacy/takeover*.rs`), VPS deploy
   (`deploy/apply.sh`, `deploy/bootstrap.rs` + `internal/services/awg/*`),
   разбор Go buildinfo в `runtime.rs::inspect`. Замена там дала бы ложный
   зелёный grep и сломала бы поглощение старого процесса и VPS-установку.
3. Маркер legacy-раскладки OpenWrt (`rust/config/src/paths.rs`) принимает
   оба имени бинаря: старый `amneziawg-go` и новый `n2s-awg-engine`.
4. `doctor.rs` (`awg.engine.foreign_go`) остаётся read-only детектором.

## Проверка

- `cargo test --locked -p nfqws2-awg-profile -p nfqws2-config` — зелёный.
- `cargo clippy --locked --workspace --all-targets -- -D warnings` — зелёный.
- `cargo fmt --all -- --check` — зелёный.
- `scripts/agent/check.sh --fast` — зелёный.
