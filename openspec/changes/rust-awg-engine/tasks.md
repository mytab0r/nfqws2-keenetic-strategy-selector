# Tasks: Rust-движок AmneziaWG и выбор движка

Правило для каждой задачи: `cargo test -p <crate>` +
`cargo clippy -p <crate> --all-targets -- -D warnings`; внешние команды —
только через подставной `nfqws2_router_command::Runner`, живое железо — по
отдельной команде владельца.

## 1. Выбор движка и совместимость с нативным путём (первый приоритет)

- [x] 1.1 Чистая функция `select_engine(native: &NativeAwg, kernel: bool,
      artifact: Option<&Path>, occupied: &[String]) -> EngineChoice` в
      `rust/awg-profile/src/runtime/engine.rs` (или в `runtime.rs` рядом с
      `detect_native_awg`, `rust/awg-profile/src/runtime.rs:450`). Вход
      `native` — результат `detect_native_awg`; правила: `native` пригоден
      (`detected && obfs_module` и нативный путь включён) → `NativeFirmware`
      и Rust-движок НЕ запускается; иначе нативный userspace-артефакт →
      `RustUserspace`; иначе при `kernel` → `KernelModule`; иначе `None`
      с причиной. Совместимость `detect_native_awg` → движок обязательна:
      любой `detected=true` без `RustUserspace`-подмены.
      Проверка: unit-тесты `native_path_blocks_rust_engine` (ndm+xt_WGOBFS →
      `NativeFirmware`, движок не спавнится), `native_detected_without_obfs_does_not_pick_native`,
      `openwrt_without_kernel_picks_rust_engine`, `no_artifact_and_no_kernel_reports_none`
      с mock `Runner`.
- [x] 1.2 `detect_native_awg` остаётся единственным источником признаков
      прошивки (не дублировать чтение `proc/version`/`proc/modules` в новом
      модуле); `usable` вычисляется по тому же правилу, что в
      `select_engine`, без расхождения полей.
      Проверка: unit `native_usable_matches_engine_choice` (для всех
      комбинаций `detected/obfs_module` значение `usable` согласовано с
      выбором), существующие тесты `native_awg_*` в `runtime.rs` зелёные.
- [x] 1.3 Статус `GET /api/awg2` (и диагностика) отдаёт `engine` и `reason`
      рядом с `native`, без изменения существующих полей; при
      `NativeFirmware` явно указано, что свой движок не запущен.
      Проверка: unit на JSON-схему `engine == "native-firmware"` при
      `native.detected && obfs_module`; тест роутера статуса.

## 2. Rust-движок `rust/awg-engine` (userspace, UAPI)

- [ ] 2.1 Каркас crate `rust/awg-engine`: CLI (`-f`, имя интерфейса,
      конфиг/UAPI), TUN-устройство, UAPI-сокет в изолированном каталоге
      движка (не общий с `amneziawg-go`), протокол `get`/`set`/`listen_port`/
      `fwmark`, zeroize ключей в памяти и запрет их вывода в логи.
      Проверка: unit-тесты парсера/сериализатора UAPI на фикстурах
      `amneziawg-go` (peers, allowed-ips, preshared, obf-параметры),
      тест «приватный ключ не попадает в stderr/журнал».
- [ ] 2.2 Крипто и транспорт: handshake Noise IKpsk2 и data-транспорт на
      проверенных крейтах, обфускация AWG (Jc/Jmin/Jmax/S1/S2/H1–H4),
      таймеры (handshake/rekey/keepalive), переотправка. Без самописной
      криптографии.
      Проверка: unit-тесты KDF/обфускации на тестовых векторах и
      loopback-тест двух экземпляров движка (handshake + ping-эхо через
      TUN в netns/на хосте без роутера).
- [ ] 2.3 Интеграция в панель: `Runtime::new` получает путь к
      `n2s-awg-engine` из ресурсов сборки; `launcher`/install/archive
      принимают Rust-движок и больше не требуют `amneziawg-go`
      (`rust/panel/src/awg_profiles/install.rs:43`,
      `rust/awg-profile/src/client/linux/launcher.rs:79`,
      `rust/panel/src/http.rs:99`, `rust/panel/src/cli.rs:24`,
      `rust/panel/src/dnsserver/http.rs:84`). Ошибка при отсутствии артефакта
      — явная, со ссылкой на сборку под арку.
      Проверка: unit на подставном `Runner` — launcher запускает
      `n2s-awg-engine` с `-f`, не ищет `amneziawg-go`; старые пути и
      сообщения покрыты тестами отказа.
- [ ] 2.4 Изоляция интерфейсов: перед созданием `awgN` проверять
      `/sys/class/net` (фикстура), занятость сокета и маркер владельца;
      чужой (kernel/прошивочный/старый) интерфейс или сокет → явная
      ошибка, без удаления и без перепривязки; `nwg*` движок не трогает
      никогда.
      Проверка: unit-тесты `engine_refuses_foreign_interface`,
      `engine_skips_occupied_name` на временном sysfs + mock `Runner`;
      симметричный тест, что `NativeFirmware`-режим не вызывает запуск
      движка.
- [ ] 2.5 Кросс-сборка и упаковка `n2s-awg-engine` под
      `aarch64`/`armv7`/`mipsel` (те же условия, что для `awgtun-cli` в
      `rust-awg-openwrt` 2.4: фиксированный commit, SHA256, ELF-check),
      включение в compact-сборку и preflight. `mips` — по факту сборки;
      отсутствие артефакта — явная ошибка выбора движка.
      Проверка: CI-шаг сборки + тест preflight с mock `Runner` на наличии/
      отсутствии бинаря.

## 3. Нативный путь Keenetic (первый в приоритете)

- [ ] 3.1 В `select_engine` и `Runtime` закрепить: при пригодном нативном
      пути панель использует `nwg*` прошивки, Rust-движок не стартует,
      `awg*` не создаётся, конфликт имени с `nwg*`/kernel — ошибка выбора,
      а не тихий fallback.
      Проверка: unit «detected ndm+xt_WGOBFS → engine=native-firmware,
      launcher не вызван (mock Runner: ожидаемый набор команд пуст)» +
      тест `awg_profiles`, что API показывает выбранный движок.
- [ ] 3.2 Совместимость с kernel-режимом `kmod-amneziawg` из
      `rust-awg-openwrt` (2.2–2.3): если модуль есть и профиль поддержан —
      `KernelModule`, без запуска userspace; при `EINVAL`/`EOPNOTSUPP` —
      выбор `RustUserspace` (при наличии артефакта) или явная ошибка.
      Проверка: unit на mock `Runner` с фикстурой `awg set` rc≠0 →
      `RustUserspace`; без артефакта → `None` с причиной.

## 4. Стыковка с mihomo (после стабильного движка)

- [ ] 4.1 Точка интеграции для `openspec/changes/mihomo-rust/`: маршрут
      target mihomo и `nwg*`/`awg*`/Rust-движок не занимают один интерфейс
      и одну таблицу; конфликт — явная ошибка плана маршрутизации.
      Проверка: unit-тест плана маршрутизации (mihomo + AWG одновременно,
      конфликт имени) на mock `Runner`.
- [ ] 4.2 Документация и UI: в статусе показать движок и причину выбора,
      в `docs/contracts.md` зафиксировать матрицу «платформа/натив/ядро →
      движок». Проверка: ревью контрактов + тест статуса роутера.

## 5. WARP probe parity (Go → Rust)

- [x] 5.1 UAPI listen_port removed: `uapi_message` no longer emits `listen_port` to match Go's `RenderUAPISetWithMark`. Test: `uapi_message_never_emits_listen_port_even_when_config_has_it`.
- [x] 5.2 WARP endpoint candidates/ranking: `warp_endpoint_candidates` mirrors Go's `prioritizeWARPEndpoints` (non-2408 current, 11 bootstrap, ping-ranked generated, known endpoints, current default last; case-insensitive dedup, limit 16). ICMP ping scorer injectable; tests use stub. Test: `warp_endpoint_candidates_order_and_dedup`.
- [x] 5.3 Endpoint /32 route pinning: `probe_warp_endpoint` pins `/32` (`/128` v6) via default gateway before UAPI using `ip route add` (matching Go's `awgEndpointRouteCmd`). RAII guard cleans up on error/timeout; on success pin kept for tunnel lifetime and cleaned up on stop. Default route selection mirrors Go's `selectDefaultRoute` (skips awgIface and awg*, handles `default dev <iface>` without `via`). Pre-existing foreign /32 routes are not overwritten or deleted.
