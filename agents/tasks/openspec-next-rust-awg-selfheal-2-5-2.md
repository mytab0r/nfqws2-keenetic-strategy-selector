# Задача openspec-next-rust-awg-selfheal-2-5-2

- **Находка:** openspec.next.rust-awg-selfheal.2-5-2 (issue #406, пункт tasks.md:99)
- **Роль:** implementer
- **Ветка:** task/openspec-next-rust-awg-selfheal-2-5-2 (от n2s)
- **Severity:** warn
- **Оценка:** S

## Контекст (проверено аудитом на HEAD)

| Файл | Строки | Почему важно |
|---|---|---|
| `rust/awg-profile/src/doctor.rs` | 290-298, 4430+ | реестр CHECKS: `awg.engine.foreign_go` heal должен быть read-only (Manual), а не adopt |

Существующие тесты рядом:
- `doctor::tests::foreign_go_detects_foreign_process` — детект чужого `amneziawg-go`
- `doctor::tests::foreign_go_clean_when_none` — чисто без процессов

## Что сделать (Definition of Done)

- [x] `awg.engine.foreign_go` heal = `heal_manual` (только отчёт, без `kill`/`ip link del`/`rm socket`/старта своего движка)
- [x] Удалён код adoption: `heal_foreign_go_adopt`, `foreign_go_with_iface`, `engine_path`
- [x] Новый тест `doctor::tests::foreign_go_heal_is_manual_and_read_only` на подставном раннере (падает на базе, проходит с фиксом)
- [x] `cargo test -p nfqws2-awg-profile --lib doctor` 52 passed, `clippy -D warnings`, `cargo fmt --check`
- [x] `scripts/agent/check.sh --fast` и полный `scripts/agent/check.sh` зелёные
- [x] `agents/evidence/openspec-next-rust-awg-selfheal-2-5-2.json` с `red_failed=true, green_passed=true, self_review`
- [x] Задача 2.5.2 отмечена `[x]` в `openspec/changes/rust-awg-selfheal/tasks.md`
- [x] Запись в `CHANGELOG.md`

## Границы

- **allowed_paths:** `rust/awg-profile/src/doctor.rs`
- **запрещено:** `cmd/`, `internal/`, `*.go`, `dist/`, `target/`, `*.ipk`, данные роутера, секреты
- **контракты:** docs/contracts.md C2, C3, C8, C9, C12, C14, C19

## Релевантные уроки

- L-001 — проверять compact-сборку, а не только свою цель

## Эскалация (не блокирует конвейер)

Не требуется: решение выводится из репозитория (design.md §1.1, матрица проверок, пункт 2.5.2).
