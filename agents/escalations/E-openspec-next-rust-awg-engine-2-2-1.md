# E-openspec-next-rust-awg-engine-2-2-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-28
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-rust-awg-engine-2-2-1.md

## Что не сошлось

Факт: `claude` превысил таймаут 2400 с. Ветка `task/openspec-next-rust-awg-engine-2-2-1` запушена, PR не открыт.

## Как закрыто

Доделано вручную (implementer в worktree `fix-395`):
- Реализован Handshake Noise IKpsk2 через крейт `snow` (25519 + ChaChaPoly + BLAKE2s),
  preshared-ключ на позиции 2 (поддержка `psk2`).
- Обфускация AWG: параметры Jc/Jmin/Jmax/S1/S2/H1–H4, магические заголовки,
  junk-пакеты, padding handshake-пакетов (`src/crypto.rs`).
- Unit-тесты на тестовых векторах: `rust/awg-engine/tests/crypto.rs` (KDF,
  обфускация, сквозной handshake IKpsk2 + транспорт).
- `cargo test -p n2s-awg-engine` зелёный (все тесты, без `#[ignore]`),
  `cargo clippy -p n2s-awg-engine --all-targets -- -D warnings` зелёный,
  `cargo fmt` применён.
- Пункт 2.2.1 отмечен `[x]` в `openspec/changes/rust-awg-engine/tasks.md`.
- CHANGELOG.md дополнён записью про 2.2.1.
- Evidence: `agents/evidence/openspec-next-rust-awg-engine-2-2-1.json`
  (red_failed=true, green_passed=true, weak=null).
- Коммит и push в ветку `task/openspec-next-rust-awg-engine-2-2-1`, PR #395
  обновлён и переведён в `ready`.

Открытая эскалация закрыта; конвейер не блокировался.
