# Design: warp-service-autorotate

## Поток данных

```
supervisor Action::Wait (healthy, recent handshake, enabled WARP)
  -> warp_service_health
     -> connection_check::probe_service(iface, target)
        -> probe::service / probe (tokio, rustls, hyper)
           -> DNS A-запрос 1.1.1.1:53 через WARP:
              routes::Lease (1.1.1.1) table 997/rule pref 65/proto 99
              UDP bind_device(awgN) + SO_MARK 0x60000000, 3s
           -> routes::Lease::install(iface, host_ip)
              /32 dev awgN table 997 proto 99 metric 1
              fwmark 0x60000000, rule pref 65 proto 99 -> table 997
           -> TCP:443 bind_device(awgN), SO_MARK 0x60000000
           -> TLS SNI host + сертификат + HTTP GET 2xx/3xx
        -> routes::Lease::release
     -> on 2nd failure: Tunnel::rotate_warp_endpoint
        -> Owner::rotate_warp_endpoint -> rotate_warp_endpoint_live
           -> prioritize_warp_endpoints(current, known_warp_endpoints(doc), []), max 4 attempts
           -> add_endpoint_route(new /32) with added_by_us
           -> apply_warp_endpoint: UAPI endpoint + get=1 fresh handshake
           -> set_conf_endpoint -> persist_warp_endpoint
           -> receipt.update_config (atomic replace)
           -> keep new pinned route, remove old only if ours
```

## Инварианты

- Проверка сервиса и DNS идут только с `bind_device` на `awgN` и mark
  `0x60000000`; маршруты DNS (`1.1.1.1`) и сервиса нужны только на время lease
  и удаляются при выходе, включая ошибки и отмену.
- Временный `/32` маршрут ставится только для допустимого IPv4 (не
  unspecified/loopback/multicast/broadcast/link-local); table 997 и proto 99
  проверяются через `check_ip_names`.
- `EndpointRouteGuard` удаляет маршрут только при `added_by_us = true`. При
  повторном использовании существующего чужого маршрута он остаётся.
- Ротация не запускается для temporary/nested/outer/permanent туннелей, при
  непустых `endpoint_backups` или `double_tunnel_id`, а также если fingerprint
  конфигурации изменился между тиком и ротацией.
- При отказе применения candidate старая конфигурация и старый endpoint
  восстанавливаются; ошибки отката добавляются к тексту ошибки. При ошибке
  `persist_warp_endpoint` или `receipt.update_config` выполняется обратный
  порядок откатов; новый маршрут снимается RAII-guard'ом, старый остаётся.
- В одном тике проверяется одна цель (`service_index` по кругу);
  `service_failures[i]` хранит счётчик для каждой цели отдельно. Успех цели
  сбрасывает её счётчик; после ротации сбрасываются все и ошибка очищается.
- Ошибка ротации сбрасывает счётчик цели и назначает повтор через 60 с,
  поверх ошибки в `Recovery.error` и событии.

## Ошибки и откаты

1. Ошибка UAPI/свежего handshake у candidate — маршрут удаляется guard'ом,
   пробуется следующий candidate (не более 4).
2. Ошибка `set_conf_endpoint` — возврат прежнего endpoint через UAPI.
3. Ошибка записи в БД — возврат прежнего endpoint через UAPI; БД не менялась.
4. Ошибка обновления receipt — откат endpoint в БД, возврат прежнего endpoint
   через UAPI, fingerprint receipt возвращается к прежнему.
5. Если ни один candidate не подошёл — один откат на прежний endpoint (если
   была хотя бы одна попытка), ошибка содержит список причин.

## Тесты

- `client::supervisor::tests::warp_service_failures_trigger_endpoint_rotation_after_threshold`:
  фейковый туннель, обход 4 целей, два провала YouTube, проверка одного
  вызова ротации, обновления `candidate` и сброса счётчиков.
- `client::connection_check::probe::tests::dns_probe_rejects_unusable_and_malformed_answers`:
  DNS-ответ через WARP проходит `nfqws2_dns::validate_answer`, пригодность IPv4.
- Полный набор `nfqws2-awg-profile`: 354 passed, 4 ignored.
- `cargo clippy -p nfqws2-awg-profile --all-targets -- -D warnings` и
  `cargo fmt --all -- --check` — чистые.
