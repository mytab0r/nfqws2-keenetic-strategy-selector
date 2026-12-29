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

- [x] 2.1.1 Создать `rust/awg-engine/Cargo.toml` + `src/main.rs`: CLI с `-f`
      (конфиг), имя интерфейса, UAPI-сокет в изолированном каталоге движка;
      проверка: `cargo build -p n2s-awg-engine` и
      `target/debug/n2s-awg-engine --help` с кодом 0.
- [x] 2.1.2 `src/tun.rs` + `src/uapi.rs`: TUN-устройство, UAPI-сокет в
      изолированном каталоге, протокол `get`/`set`/`listen_port`/`fwmark`;
      проверка: unit-тесты парсера/сериализатора UAPI на фикстурах
      `amneziawg-go` (`rust/awg-engine/tests/uapi.rs`).
- [x] 2.1.3 Zeroize ключей в памяти и запрет вывода ключей в логи
      (`src/zeroize.rs`, логирование без ключей); проверка: тест
      «приватный ключ не попадает в stderr/журнал».
- [x] 2.2.1 Handshake Noise IKpsk2 + обфускация AWG (Jc/Jmin/Jmax/S1/S2/H1–H4)
      на проверенных крейтах, без самописной криптографии; проверка:
      unit-тесты KDF/обфускации на тестовых векторах
      (`rust/awg-engine/tests/crypto.rs`).
- [x] 2.2.2 Data-транспорт, таймеры (handshake/rekey/keepalive),
      переотправка; проверка: loopback-тест двух экземпляров движка
      (handshake + ping-эхо через TUN в netns)
      (`rust/awg-engine/tests/transport.rs`).
- [x] 2.3.1 `Runtime::new` получает путь к `n2s-awg-engine` из ресурсов
      сборки; `launcher`/install/archive принимают Rust-движок и не требуют
      `amneziawg-go` (`rust/panel/src/awg_profiles/install.rs:43`,
      `rust/awg-profile/src/client/linux/launcher.rs:79`,
      `rust/panel/src/http.rs:99`, `rust/panel/src/cli.rs:24`,
      `rust/panel/src/dnsserver/http.rs:84`); проверка: unit на подставном
      `Runner` — launcher запускает `n2s-awg-engine` с `-f`, не ищет
      `amneziawg-go`.
- [x] 2.3.2 Ошибка при отсутствии артефакта — явная, со ссылкой на сборку
      под арку; старые пути и сообщения покрыты тестами отказа; проверка:
      unit-тесты отказа (mock `Runner`, отсутствующий бинарь → ошибка со
      ссылкой на сборку).
- [x] 2.4.1 Перед созданием `awgN` проверять `/sys/class/net` (фикстура),
      занятость сокета и маркер владельца; чужой/занятый интерфейс → явная
      ошибка, без удаления и без перепривязки; `nwg*` движок не трогает
      никогда; проверка: unit-тесты `engine_refuses_foreign_interface`,
      `engine_skips_occupied_name` на временном sysfs + mock `Runner`
      (`rust/awg-engine/tests/iface.rs`).
- [x] 2.4.2 Симметричный тест: `NativeFirmware`-режим не вызывает запуск
      движка; проверка: unit-тест, launcher не вызван (mock Runner:
      ожидаемый набор команд пуст).
- [x] 2.5.1 Кросс-сборка `n2s-awg-engine` под `aarch64`/`armv7`/`mipsel` с
      фиксированным commit, SHA256, ELF-check; проверка: CI-шаг сборки +
      тест preflight с mock `Runner` на наличии бинаря.
- [x] 2.5.2 Включение в compact-сборку и preflight; отсутствие артефакта —
      явная ошибка выбора движка; проверка: тест preflight с mock `Runner`
      на отсутствии бинаря → ошибка выбора движка.

## 3. Нативный путь Keenetic (первый в приоритете)

- [x] 3.1.1 В `select_engine` и `Runtime`: при пригодном нативном пути
      панель использует `nwg*`, Rust-движок не стартует, `awg*` не
      создаётся; проверка: unit «detected ndm+xt_WGOBFS →
      engine=native-firmware, launcher не вызван (mock Runner: пустой набор
      команд)» + тест `awg_profiles`, что API показывает выбранный движок.
- [x] 3.1.2 Конфликт имени с `nwg*`/kernel — ошибка выбора, а не тихий
      fallback; проверка: unit-тест на mock `Runner` с конфликтом имени →
      ошибка выбора движка.
- [x] 3.2.1 Совместимость с `kmod-amneziawg`: модуль есть и профиль
      поддерживается → `KernelModule` без userspace; проверка: unit на
      mock `Runner` с фикстурой `awg set` rc=0 → `KernelModule`.
- [x] 3.2.2 При `EINVAL`/`EOPNOTSUPP` — выбор `RustUserspace` (при
      артефакте) или явная ошибка; без артефакта → `None` с причиной;
      проверка: unit на mock `Runner` с фикстурой `awg set` rc≠0 →
      `RustUserspace`; без артефакта → `None` с причиной.

## 4. Стыковка с mihomo (после стабильного движка)

- [x] 4.1.1 Точка интеграции для `openspec/changes/mihomo-rust/`: маршрут
      target mihomo и `nwg*`/`awg*`/Rust-движок не занимают один интерфейс
      и одну таблицу; проверка: unit-тест плана маршрутизации (mihomo +
      AWG одновременно) на mock `Runner`.
- [x] 4.1.2 Конфликт интерфейса/таблицы — явная ошибка плана маршрутизации;
      проверка: unit-тест конфликта имени/таблицы → ошибка плана.
      Сделано: `Plan::validate` (`rust/awg-rules/src/kernel/plan.rs`) отклоняет
      mihomo-цель с именем из пространства `awg*`/`nwg*` и `Fwmark` с нулевой
      либо занятой AWG/Keenetic меткой (`0x3ff00000`, `MIHOMO_MARK`); тест
      `mihomo_conflicting_interface_name_or_table_is_plan_error`.
- [x] 4.2.1 Документация и UI: в статусе показать движок и причину выбора,
      в `docs/contracts.md` матрица «платформа/натив/ядро → движок»;
      проверка: ревью контрактов + тест статуса роутера.

## 5. WARP probe parity (Go → Rust)

- [x] 5.1 UAPI listen_port removed: `uapi_message` no longer emits `listen_port` to match Go's `RenderUAPISetWithMark`. Test: `uapi_message_never_emits_listen_port_even_when_config_has_it`.
- [x] 5.2 WARP endpoint candidates/ranking: `warp_endpoint_candidates` mirrors Go's `prioritizeWARPEndpoints` (non-2408 current, 11 bootstrap, ping-ranked generated, known endpoints, current default last; case-insensitive dedup, limit 16). ICMP ping scorer injectable; tests use stub. Test: `warp_endpoint_candidates_order_and_dedup`.
- [x] 5.3 Endpoint /32 route pinning: `probe_warp_endpoint` pins `/32` (`/128` v6) via default gateway before UAPI using `ip route add` (matching Go's `awgEndpointRouteCmd`). RAII guard cleans up on error/timeout; on success pin kept for tunnel lifetime and cleaned up on stop. Default route selection mirrors Go's `selectDefaultRoute` (skips awgIface and awg*, handles `default dev <iface>` without `via`). Pre-existing foreign /32 routes are not overwritten or deleted.
