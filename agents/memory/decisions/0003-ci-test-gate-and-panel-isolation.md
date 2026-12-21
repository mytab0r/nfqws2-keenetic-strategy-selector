# ADR 0003: изоляция panel-теста от хостового iptables и статус `test`

- **Статус:** принято (2026-12-21); п. 2 и 4 заменены ADR 0004 — `test` включён в required
- **Контекст:** CI job `test` (`compact.yml`, ubuntu-latest) падал на
  `rust/panel: tests::routing_http_off_noop_legacy_refusal_and_idle_shutdown`
  с `iptables exit status: 4` (левая сторона 400, правая 200) при 430 зелёных
  тестах. Strace показал: тест через `kernel::restore`/HTTP cleanup доходит до
  `dnsserver::redirect::reconcile_dns_redirect`, который вызывал хостовой
  `iptables -t nat -S PREROUTING` даже для пустого списка мостов. На CI runner
  xtables занят/недоступен → exit 4; локально тест зелёный.

## Решения

1. **Шов по runner'у.** `dnsserver::Service` хранит
   `redirect_runner: Arc<dyn nfqws2_router_command::Runner>`. Продовый
   `Service::new` использует `System` (поведение не меняется). Тестовый
   `AppState::open` (`#[cfg(test)]` в `rust/panel/src/http.rs`) создаёт сервис
   через `new_with_runner` с `TestRedirectRunner` (no-op: `Ok(String::new())`),
   поэтому routing-HTTP-тесты не зависят от хостового iptables и проверяют
   ровно смысл: off/no-op, отказ legacy, idle shutdown, сохранение routing-флага.
   Подмена глобального PATH отвергнута из-за гонки параллельных тестов.
2. **`test` НЕ добавляется в обязательные гейты автомержа на `n2s`.**
   После фикса panel-теста шаг `Test Rust modules` проходит, но следующий шаг
   `Build compact ARM64 packages` (`scripts/build-compact.sh`) падает на legacy-Go
   `internal/app/automation.go:378`: `sdfunc (a *App) runAutoPick` — синтаксическая
   ошибка. Править `internal/**` и `*.go` запрещено (AGENTS.md §5, контракт C2),
   а шаг `Test module installation and compatibility` также вызывает
   `go test ./cmd/... ./internal/...`. Значит, job `test` не может стать зелёным
   без запрещённой правки legacy-Go. Красный job в required-гейте заблокировал бы
   все PR, поэтому `automerge.yml` сохраняет `required="rust frontend contracts"`
   (fail-closed; отсутствие проверки = не мержим).
3. **Устаревший `N2S_FEED_VERSION: 0.1.0-rust.6` в `compact.yml`.** Он валил шаг
   сборки `test` и job `mips`: `build-rust-compact.sh` требует раздел
   `## [<version>]` в `CHANGELOG.md`. Версия теперь выводится из последнего
   релизного заголовка `CHANGELOG.md`; тест
   `test_compact_workflow_version_comes_from_changelog` не даёт вернуться к
   захардкоженному значению.
4. **Контракт C18 не расширялся:** на `n2s` обязательны `rust`+`frontend`+`contracts`;
   тест `test_automerge_requires_live_checks_and_docs` проверяет строку required.

## Проверка

- `cargo test --locked -p nfqws2-strategy routing_http_off_noop_legacy_refusal_and_idle_shutdown`
  — зелёный; 3 повторных прогона тест-бинаря — `ok`; `strace -f -e trace=execve`
  на свежем тест-бинаре — `execve` `iptables`: 0.
- CI job `test` (прогон 50837978362): шаг `Test Rust modules` прошёл, падение
  перенеслось на `Build compact ARM64 packages` — `internal/app/automation.go:378`
  `sdfunc` (подтверждает решение не включать `test` в required).
- `scripts/agent/check.sh` — полный гейт зелёный (fmt/clippy/compact/C10/frontend).
