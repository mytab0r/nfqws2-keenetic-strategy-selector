# ADR 0010: Каркас CLI `n2s-awg-engine` (change rust-awg-engine, 2.1.1)

- **Статус:** принято (2026-12-27)
- **Контекст:** нужен минимальный userspace-движок AmneziaWG на Rust; пункт 2.1.1 требует
  `rust/awg-engine/Cargo.toml` + `src/main.rs` с CLI: `-f/--config`, `--socket PATH`,
  позиционное имя интерфейса, 0 зависимостей, только stdlib.
- **Связанная эскалация:** `agents/escalations/E-openspec-next-rust-awg-engine-2-1-1.md` (RESOLVED).

## Решение

1. `rust/awg-engine/Cargo.toml`: `name = "n2s-awg-engine"`, `edition = "2021"`, `publish = false`,
   `[lints] workspace = true`. Нет зависимостей.
2. `src/main.rs`: `run(args)` парсит argv, возвращает `RunOutcome::Help | Args(Config|Socket|Iface)`;
   `main()` печатает `--help` и возвращает `ExitCode::SUCCESS` или `FAILURE` по ошибке.
   CLI: `-f CONFIG` / `--config CONFIG`, `--socket PATH`, `<IFACE>`, `--help` rc=0.
3. Unit-тесты в `src/main.rs`: `--help` → Help, `-f`/`-–config` ловят значение, `--socket` ловит
   значение, позиционный iface, неизвестный флаг → ошибка, отсутствие значения для флага → ошибка.
4. Проверка: `cargo build -p n2s-awg-engine`, `target/debug/n2s-awg-engine --help` rc=0,
   `cargo test -p n2s-awg-engine` — 8 тестов, все зелёные.
5. red_green: `cargo test -p n2s-awg-engine` — на base rc=101 (пакет не найден), на head rc=0
   (8 тестов пройдено). Доказательство в `agents/evidence/openspec-next-rust-awg-engine-2-1-1.json`.
6. 2.1.2+ (TUN/UAPI/кросс-сборка) не входят в эту задачу — minima 2.1.1.

## Почему

Разбор аргументов вынесен в чистую функцию `run()` без вызова `process::exit`, чтобы unit-тесты
не убивали процесс тестовогораннера. `RunOutcome::Help` отделяет справку от аргументов. `CARGO_EXE`
недоступен во время компиляции, поэтому тесты вызывают `run()` напрямую, а не через `Command`.
