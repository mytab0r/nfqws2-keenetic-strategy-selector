# ADR 0003: изоляция panel-теста от хостового iptables и `test` в обязательных гейтах

- **Статус:** принято (2026-12-21)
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
2. **`test` становится обязательным для автомержа на `n2s`.** Причина: после
   устранения хостовой зависимости единственный известный флейк `test` устранён;
   `test` — единственная проверка, которая гоняет полный workspace/panel/compact/
   packaging/frontend-тесты. `automerge.yml` теперь требует
   `rust frontend contracts test` (fail-closed; отсутствие проверки = не мержим).
   Устаревший `N2S_FEED_VERSION: 0.1.0-rust.6` в `compact.yml` также валил
   шаг сборки `test` (и job `mips`): `build-rust-compact.sh` требует раздел
   `## [<version>]` в `CHANGELOG.md`. Версия теперь выводится из последнего
   релизного заголовка `CHANGELOG.md`; тест `test_compact_workflow_version_comes_from_changelog`
   не даёт вернуться к захардкоженному значению.
   Другие jobs (`mips`, `openwrt`) остаются необязательными: они собирают
   релизные артефакты и исторически падают на несвязанных с PR ветках.
3. Контракт C18 обновлён (`rust`+`frontend`+`contracts`+`test`), тест
   `test_automerge_requires_test_and_docs` проверяет строку required.

## Проверка

- `cargo test --locked -p nfqws2-strategy routing_http_off_noop_legacy_refusal_and_idle_shutdown`
  — зелёный; 3 повторных прогона тест-бинаря — `ok`; `strace -f -e trace=execve`
  на свежем тест-бинаре — `execve` `iptables`: 0.
- `scripts/agent/check.sh` — полный гейт зелёный (fmt/clippy/compact/C10/frontend).
