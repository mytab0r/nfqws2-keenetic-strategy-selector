# Tasks: warp-service-autorotate

- [x] 1.1 Обобщить HTTPS-probe в `connection_check/probe.rs` на произвольный
      IPv4 хост/путь (`Target`, `resolve_ipv4`, TLS SNI и проверка сертификата,
      таймаут 6 с) и сохранить trace-проверку `1.1.1.1/cdn-cgi/trace`.
      Проверка: `cargo test -p nfqws2-awg-profile`.
- [x] 1.2 Добавить цели сервисов (`youtube`, `telegram`, `discord`, `instagram`)
      и `probe_service` в `connection_check.rs`; маршрутизацию динамического
      `/32` table 997/rule pref 65/proto 99 с учётом владения маршрутом в
      `probe/routes.rs`.
      Проверка: компиляция и существующие тесты `nfqws2-awg-profile`.
- [x] 1.3 Добавить живой UAPI-своп endpoint `Owner::rotate_warp_endpoint`:
      кандидаты из `prioritize_warp_endpoints`/`known_warp_endpoints` без ping-скана, до 4 попыток, проверка
      `errno=0` и свежего handshake по `get=1`, пин нового `/32`, persist
      endpoint в БД, обновление fingerprint receipt в `receipt.rs`, откаты при
      ошибках; API-метод по умолчанию в `client.rs`.
      Проверка: `cargo test -p nfqws2-awg-profile`.
- [x] 1.4 Встроить health-цикл в `supervisor.rs`: 15 с, round-robin 4 целей,
      порог 2 провала, ограничение на WARP standard single-tunnel без
      `endpoint_backups`/`permanent`/`double_tunnel_id`, обновление fingerprint
      и candidate, сброс/повтор через 60 с; unit-тест
      `warp_service_failures_trigger_endpoint_rotation_after_threshold`.
      Проверка: `cargo test -p nfqws2-awg-profile`.
- [x] 1.5 Обновить OpenSpec-план и `CHANGELOG.md`.
      Проверка: `scripts/agent/check.sh --fast`.
- [x] 1.6 Прогнать полный гейт `scripts/agent/check.sh`.
      Проверка: гейт зелёный (кроме известных незавершённых пунктов других
      change, если они есть на базе).

- [x] 1.7 DNS сервисов резолвится внутри WARP (1.1.1.1:53, table 997,
      bind_device, mark), ответ валидируется `nfqws2_dns`.
      Проверка: `cargo test -p nfqws2-awg-profile`.
