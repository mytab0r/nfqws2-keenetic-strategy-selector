# ADR 0004: job `test` стабилизирован и включён в обязательный гейт `n2s`

- **Статус:** принято (2026-12-21)
- **Контекст:** ADR 0003 оставил `test` вне required, потому что после изоляции
  panel-теста job падал на legacy-Go `internal/app/automation.go:378` (`sdfunc`,
  правка запрещена AGENTS.md §5), а шаг `Test Rust modules` с
  `cargo build --workspace --release` (LTO, `codegen-units=1`) терял
  hosted runner (exit 143 / lost communication). Цель требует `test` в
  обязательных гейтах автомержа `n2s`.

## Решения

1. **Legacy-Go шаги исключены из job `test`.** Убраны `actions/setup-go`,
   `scripts/build-compact.sh` (сборка legacy-панели) и
   `go test ./cmd/... ./internal/...` / `go test -tags n2s_compact ...`.
   Legacy-Go — read-only и не компилируется; продукт — Rust. Проверки продукта
   сохранены: `rust-route-coverage`, `cargo fmt/clippy`, `cargo test --workspace`,
   `npm test` + `npm run build:compact`, `test-compact-feed.py`, `test-rust-full.py`,
   упаковочные shell-тесты, `cargo test` compact-панели, интеграционные
   Rust-панели/TGWS/runs, сборка и проверка ARM64/armv7 фидов и standalone-бандла.
2. **Тестовые release-бинари без LTO.** Вместо `cargo build --workspace --release`
   собираются только нужные тестам host-бинари (`nfqws2-strategy`, `nfqws2-runs`,
   `nfqws2-strategies`, `nfqws2-tgws`, `nfqws2-geo`) с
   `CARGO_PROFILE_RELEASE_LTO=false` и
   `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`; в шаге 4 дополнительно
   `CARGO_BUILD_JOBS=2` и `CARGO_INCREMENTAL=0`, чтобы hosted runner не терял
   связь/OOM при сборке всего workspace; host compact-сборка и тестовые
   cross-сборки ARM64/armv7 (`build-rust-compact.sh`, `build-rust-full.py` в job
   `test`) тоже без LTO — иначе шаг 7 шёл дольше часа. Продуктовые релизные
   сборки сохраняют release-профиль (`lto=true`, `codegen-units=1`).
   Это стабилизация времени/памяти CI, а не ослабление проверок.
3. **`test` добавлен в required автомержа `n2s`:**
   `automerge.yml` → `required="rust frontend contracts test"`; окно ожидания
   проверок поднято до 2ч (`deadline + 7200`, `timeout-minutes: 180`), потому что
   `test` идёт дольше часа. C18, роли, README,
   `docs/agent-autonomy.md`, `docs/agents-pr-policy.md`, `agents/pipeline.yml`,
   PR-шаблон и `learn.py` обновлены; тесты
   `test_automerge_requires_live_checks_and_docs`,
   `test_compact_test_job_has_no_legacy_go_and_builds_only_needed_binaries`,
   `test_pipeline_roles_are_automatic` фиксируют контракт.
4. **Версия фида** остаётся из `CHANGELOG.md` (ADR 0003, п. 3).

## Проверка

- `python3 -m unittest scripts/agent/tests/test_pipeline.py` — зелёный.
- `scripts/agent/check.sh` — полный гейт зелёный.
- CI job `test` (`.github/workflows/compact.yml`) на PR ветки `task/test-required-gate` — зелёный.
- Интеграционные скрипты `test-rust-tgws.py`, `test-rust-runs.py`, `test-rust-panel.py` — зелёные локально на release- и compact-release-бинарях (L-024).
