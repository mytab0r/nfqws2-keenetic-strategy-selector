# План разработки агентами

Основано на аудите дерева `n2s` 2026-12-11. Статус отмечается по факту, а не по плану.

## Сделано

- `cargo fmt --check`, `clippy -D warnings`, тесты core/store/awg-rules и сборка фронта — CI на self-hosted раннере канала `n2s-lab` (`.github/workflows/ci.yml`). Фронт-джоба зелёная; rust-джоба гоняет тот же набор, что и раньше.
- Ежедневный sweep алертов (`.github/workflows/alerts.yml`): code scanning читается, dependabot и secret scanning отдают 403 рабочему токену и попадают в тело issue как слепая зона. Issue «Security sweep» обновляется на месте.
- Dependabot: alerts и security updates включены, добавлены экосистемы cargo/npm/actions.
- Инструментальная цепочка закреплена (`rust/rust-toolchain.toml`), nightly с `--include-ignored` (`.github/workflows/nightly.yml`).
- Шаблон PR с чек-листом, правило веток `task/<slug>`, `allow_auto_merge` и `delete_branch_on_merge` (`docs/agents-pr-policy.md`).
- Релиз: тег или ручной запуск собирает mipsel-фид на раннере и публикует в `stable/` и `dev/` (`rust-release.yml`, `scripts/publish-rust-feed.sh`).
- Удалён ошибочно положенный `rust/awg-rules/src/kernel/kernel.rs`; чистка журнала маршрутов компилируется.

## Неделя 1 — осталось

- Расширить прогон тестов: сейчас в гейте 429 тестов из 1338, ни один тест панели не запускается. Сначала зафиксировать список окруженческих сбоев (`docs/ci-known-failures.md`), потом добавить джобу панели на lab-раннере.
- Удалить мёртвые дубликаты: `rust/panel/src/dnsserver/http.rs` (побайтово равен `src/http.rs`, не подключён) и один из `awg_rules/tests.rs` / `tests.rs` (объявлены оба, тесты считаются дважды).
- Карта владения файлами (`CODEOWNERS`) и `docs/owners.md`: топ конфликтных файлов — `panel/src/http.rs`, `main.rs`, `config/src/lib.rs`, `CHANGELOG.md`, `awg-rules/src/kernel.rs`.
- Фрагменты changelog (`changelog.d/`), чтобы две ветки не конфликтовали в 257-килобайтном файле.

## Недели 2–3

- Один релизный пайплайн: Go-сборка сейчас в гейте (`release.yml`), Rust-сборка в отдельном — продукта два.
- `GET /api/health`: версия, каталог данных, auth, очередь.
- Nightly e2e на тестовом Keenetic (`scripts/panel-smoke.sh`) в отдельном окружении с секретом.
- Откат релиза: N-1 каталог фида и `scripts/rollback.sh`.

## Позже

- Merge queue или второй раннер: один раннер сериализует агентов.
- Вынести Go-дерево из релизного гейта, затем из дерева.
- Provenance/SBOM для ipk, rate-limit логина.

## Решения по умолчанию

- Канонический репозиторий — `mytab0r/...`; апстрим только источник мержей.
- Go — legacy, из гейта убрать.
- `2.0.0-ea-1+rustN` — dev-канал; стабильная линейка отдельно.
- ipk в git не хранить, только в ветке `gh-pages`.
