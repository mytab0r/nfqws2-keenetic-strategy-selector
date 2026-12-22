# ADR 0005: path-aware CI с сохранением обязательных check-имён

- **Статус:** принято (2026-12-22)
- **Контекст:** PR с правкой только документации или frontend гонял весь
  тяжёлый набор `compact.yml`/`ci.yml` (Rust-тесты, cross-сборки, упаковку).
  Автомерж `n2s` ждёт check-run'ы `rust`, `frontend`, `contracts`, `test` и
  fail-closed, если их нет; `paths`-фильтры в `on` убирают job целиком и ломают
  автомерж.

## Решения

1. **Job-имена не меняются, фильтруется только содержимое.** В `compact.yml`
   job `test` и в `ci.yml` jobs `rust`/`frontend` запускаются всегда; шаги
   пропускаются по выходам `scripts/ci-scope.py` (`id: scope`). В `on` нет
   `paths`-фильтров.
2. **Классификация путей — fail-closed.** `scripts/ci-scope.py` делит diff на
   `rust` (`rust/**`, `Cargo.toml`, `Cargo.lock`), `frontend` (`frontend/**`),
   `packaging` (`packaging/**`, `scripts/**` кроме `scripts/agent/**`).
   Документация/агентские файлы/openspec/CHANGELOG/README/AGENTS/CLAUDE тяжёлых
   областей не включают. `.github/workflows/**`, сам `scripts/ci-scope.py` и
   любые неизвестные пути дают `full=true` (все области true). Ошибка git,
   пустой base или нулевой SHA (новый push, workflow_dispatch) — тоже `full`.
3. **Checkout с полной историей.** В затронутых jobs `actions/checkout@v4` с
   `fetch-depth: 0`, чтобы `git diff BASE HEAD` работал для PR/push; base для
   PR — `github.event.pull_request.base.sha`, для push — `github.event.before`,
   для workflow_dispatch/пустого/нулевого — вызов без base (full).
4. **PR-гейт `test` — host + mipsel.** `test-host` гоняет Rust workspace,
   host-интеграционные тесты и упаковочные проверки; `mips` собирает и
   проверяет только `mipsel` (архитектура рабочего Keenetic); job `test` —
   лёгкий aggregator с `needs: [test-host, mips]` и `if: always()`, падает,
   если любой не `success`. Имя обязательного check-run `test` сохранено для
   автомержа. Шаги фильтруются по `scripts/ci-scope.py`: `Build compact frontend
   assets` (npm ci + условный `npm test` + всегда `build:compact`) идёт при
   `frontend||rust||packaging`; `Test Rust modules` и mipsel-сборка — при
   `rust||packaging`; упаковочные тесты — при `packaging||rust`; host-панель —
   при `rust||packaging`.
5. **Остальные архитектуры — только финальный релиз.** `openwrt`,
   `test-arm64`, `test-armv7`, `test-standalone` имеют job-level `if`:
   `refs/tags/v*` или `workflow_dispatch`; в PR они skipped и не входят в
   `needs` обязательного `test`. `build-rust-compact.sh` принимает
   `scripts/rust-mips-cc.py` как soft-float MIPS CC; каждый job сам делает
   `cargo fetch --locked` (иначе `cargo metadata --offline` в
   `build-compact-feed.py` падает).

## Проверка

- `python3 -m unittest scripts/agent/tests/test_pipeline.py` — зелёный.
- `python3 scripts/ci-scope.py` (без base) — `full=true`.
- `scripts/agent/check.sh --fast` — зелёный.
