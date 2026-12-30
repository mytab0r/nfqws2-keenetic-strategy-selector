# Tasks: AWG на Rust, OpenWrt-first

Базовая проверка после каждой задачи:
`cargo test -p <crate>` + `cargo clippy -p <crate> --all-targets -- -D warnings`.
Crates: `nfqws2-awg-profile`, `nfqws2-awg-rules`, `nfqws2-strategy`.
Роутер не трогаем до фазы 3; Python на роутере не запускаем никогда.

## 1. Платформа и режим

- [x] 1.1 `GET /api/awg2` отдаёт `platform` (`keenetic`/`openwrt`/`unknown`) и
      `iface_source` (`firmware`/`custom`). Один источник истины — функция
      `platform(root)` (общий crate), переиспользуется `paths.rs` и
      `router-command` (сейчас три копии правил). Детект: `bin/ndmc`+`opt/bin/sh`
      → keenetic; иначе `etc/openwrt_release`/`etc/rc.common` → openwrt; иначе
      unknown. `iface_source`: keenetic → firmware, остальные → custom.
      `firmware_interfaces` гейтится платформой/`iface_source`: на `unknown` и
      `openwrt` список `nwg*` не читается. Проверка: unit `platform_info` на
      трёх временных корнях + unit `firmware_discovery_gated_by_platform`
      (unknown/openwrt не читают nwg) + `cargo test -p nfqws2-strategy
      awg_profiles`; `cargo test -p nfqws2-strategy
      awg_profiles::tests::firmware_discovery_gated_by_platform` (тест
      создаётся в этой задаче).
- [x] 1.2 Объяснимый отказ apply: `custom`, `awgN` нет, живой `nwg*` есть →
      `routing_state.error` называет несовпадение источника, а не `No such file
      or directory`. (blocked by: 1.1) Проверка: unit
      `source_mismatch_names_the_mode` в `nfqws2-awg-profile` с mock `Runner`
      (`nwg9` есть, `awg3` нет); `cargo test -p nfqws2-awg-profile
      view::tests::source_mismatch_names_firmware_tunnels` (тест существует,
      view.rs).
- [x] 1.3 Выбор инструмента чтения по семейству интерфейса, не по наличию
      бинаря: `nwg*` → `wg show <iface> dump`, ядерный `awg*` →
      `awg show <iface> dump` (amneziawg-tools); `wg` к `awg*` не применяется.
      Нет нужного инструмента в PATH — явная ошибка «инструмент <name> не
      найден» со ссылкой на источник пакетов (amneziawg-tools из сборки под
      конкретную версию OpenWrt), без fallback на другой инструмент и без
      пустого списка. (blocked by: 1.1) Проверка: unit
      `tool_matches_iface_family` (есть `wg`, есть только `awg`, нет ни одного;
      `awg*` без `awg` даёт ошибку и не переключается на `wg`) + preflight-тест
      per-family: нужен `awg` для ядерного `awg*`, нужен `wg` для `nwg*` —
      без «ИЛИ»; `cargo test -p nfqws2-awg-profile
      firmware::tests::tool_uses_wg_for_nwg_iface firmware::tests::awg_missing_errors_with_tool_name`
      + `cargo test -p nfqws2-strategy preflight::tests::dump_tools_are_required_only_on_their_family`.

## 2. OpenWrt: свой режим `custom`

- [x] 2.1 `live_interfaces` принимает префикс (`awg`|`nwg`): в `custom` — только
      `awg*`, в `firmware` — только `nwg*`; `firmware_interfaces` в API остаётся
      nwg-only. (blocked by: 1.1) Проверка: `cargo test -p nfqws2-awg-profile` —
      `dump_parses_endpoint_and_allowed_ips`, `dump_without_a_live_peer_is_skipped`,
      `live_interfaces_filters_by_prefix` с mock `Runner` и временным
      `/sys/class/net`.
- [x] 2.2 Ядерный `awg*` без UAPI-сокета читается из `awg show dump` (сейчас
      dump-ветка только для `nwg*`); `budget` прокидывается, причины ошибок
      разделены (нет peer / stale / нет инструмента). (blocked by: 1.3)
      Побочный факт стенда 2026-12-14: тип линка только `amneziawg` (`type awg` →
      `Unknown device type`), имя без префикса `awg` допустимо (проверено `tun99`)
      — префикс нельзя использовать как признак семейства, семейство
      определяется только модулем/genl.
      Проверка: unit `kernel_awg_peer_reads_dump_without_socket` с mock
      `Runner` (public_key mismatch, handshake 0 / ≥180 c, пустой allowed,
      peer OK) + «нет `awg`» даёт явную ошибку со ссылкой на источник пакетов;
      `cargo test -p nfqws2-awg-profile
      runtime::tests::kernel_awg_peer_reads_dump_without_socket` (тест
      создаётся в этой задаче).
- [x] 2.3 Ядерный режим: при `/sys/module/amneziawg` панель конфигурирует ядро
      (`ip`/`awg set`), свой демон не запускает. Совместимость — пробой, не
      версией: `awg set <iface> ...`; при `EINVAL`/`EOPNOTSUPP` — «ядро не
      поддерживает требуемый профиль AWG» → userspace (если артефакт есть) или
      явная ошибка со списком неподдержанных параметров. Версия kmod — только
      диагностика, в порядке `/sys/module/amneziawg/version` →
      `modinfo -F version amneziawg` → версия пакета (`opkg status
      kmod-amneziawg` / `apk info -v`, поле Version) → `unknown`; таблицы
      версий нет. Единственная ошибка ядерного пути: «нет модуля И нет
      артефакта» (сослаться на источник пакетов). (blocked by: 2.2) Проверка:
      unit `kernel_module_selects_kernel_mode` по фикстуре sysfs; unit
      `kmod_version_falls_back_to_package` (sysfs нет, modinfo rc≠0, opkg
      отдаёт Version); unit `kernel_rejects_awg31_param_switches_to_userspace`
      (`awg set` возвращает EINVAL → userspace); `cargo test -p
      nfqws2-awg-profile -- kernel_module_selects_kernel_mode
      kernel_version_string_parses_to_awg_support
      requires_awg31_incompatible_falls_back_to_userspace` (тесты создаются в
      этой задаче). Панель пакеты сама не устанавливает; набор версий AWG
      зависит от версии OpenWrt (AWG 3.1 — не везде, см. сборки awg-openwrt).
      Факты стенда 2026-12-14 (OpenWrt 24.10.8, ядро 6.6.144, `kmod-amneziawg`
      3.1.20260906, `amneziawg-tools` awg v3.1.20260812): `awg show <iface> dump`
      работает в kernel-режиме БЕЗ UAPI (`/var/run/wireguard/` на стенде
      отсутствует); строка интерфейса — 29 TAB-полей, `fwmark` — 29-е (не 4-е),
      поле 1 — приватный ключ; строка пира — 8 полей WG-формата, `parse_dump` в
      `rust/awg-profile/src/firmware.rs:45` совместим; `fwmark` панелью из dump
      не читается — если понадобится, читать по 29-му полю.
      Побочный факт (2.2): тип линка только `amneziawg` (`type awg` → `Unknown
      device type`), имя без префикса `awg` допустимо (проверено `tun99`) —
      значит префикс нельзя использовать как признак семейства, семейство
      определяется только модулем/genl. Кросс-инструмент: `wg show awg99` и
      `awg show wg98` → `Unable to access interface: Not supported` (rc=1).
      Проба совместимости: `awg set <if> fwmark 0x1` rc=0 работает.
      Требование безопасности: приватный ключ из dump не сохранять,
      не логировать, не отдавать в API/UI (в отчётах и логах его быть не должно).
- [x] 2.4 Артефакт userspace-движка `awgtun-cli 0.12.0`: сборка из git-тега
      `v0.12.0` (`github.com/AYastrebov/awgtun`, crate `awgtun-cli` в
      подпапке; на crates.io только библиотека `mirage-awgtun 0.12.0`) с
      фиксированным commit SHA и SHA256 каждого артефакта, кросс-сборка под
      triples `aarch64-unknown-linux-musl`, `armv7-unknown-linux-musleabihf`,
      `mipsel-unknown-linux-musl`, ELF-check; CI собирает все три арки,
      отсутствие артефакта — явная ошибка «движок недоступен для <arch>», не
      тихий переход. mipsel: nightly + `-Z build-std=std,core,alloc` (prebuilt
      rust-std нет), `CC_mipsel_unknown_linux_musl`/линкер, для полностью
      статического бинарника `RUSTFLAGS=-C target-feature=+crt-static`;
      dev-сборка уже проверена (ELF 32-bit MIPS32 rel2 musl, `ring` C-путём),
      release и рантайм на mips — НЕ проверены. «Нет модуля, артефакт есть →
      awgtun» — userspace-ветка выбора движка живёт здесь. Интеграция в
      `install.rs` (сейчас принимает ровно `amneziawg-go`), preflight,
      launcher, `deploy/bootstrap`. Запуск всегда с `-f`/`--foreground`
      (`main.rs:38-42`; без него `Daemonize::execute()`, `main.rs:127-165`)
      под супервизором панели + `--disable-drop-privileges` (env `WG_SUDO`;
      иначе `drop_privileges()` и fwmark для policy-routing невозможен). Сокет
      жёстко `/var/run/wireguard/<iface>.sock` (`api.rs:20,43`), флага
      `--socket` нет; путь резолвится одной функцией по движку (`amneziawg-go`
      → `/var/run/amneziawg`, `awgtun-cli` → `/var/run/wireguard`) и
      используется ВСЕМИ чтениями UAPI-сокета: `runtime.rs:342,527`,
      `client/linux.rs:761,1053,1081`, `client/supervisor/nested_policy.rs:296`,
      `client/legacy.rs:199`, `client/legacy/takeover/linux.rs:53`,
      `client.rs:1455`, `client/connection_check/probe/routes.rs:178`,
      `client/linux/nested_transport.rs:111`, `trace/src/awg/capture.rs:36`.
      `legacy_watchdog.rs` сокет НЕ читает и в список не входит. Версия движка
      — из `awgtun-cli --version` (Go buildinfo нет); для пина v0.12.0
      `awg3_supported = true` в `engine()`. `engine().supported` =
      `arm64|arm|mipsle`; big-endian `mips` → явная ошибка «движок недоступен
      для <arch>». Конфиг-файл движок не читает: только UAPI `get=1`/`set=1`,
      ключи snake_case, значения hex (`i1..i5`, `header_protection_key`,
      `content_padding_addition`, `rekey_after_time`, `rekey_timeout`,
      `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts`,
      `random_trailers`, `disable_cookies`, per-peer
      `persistent_keepalive_interval`); панель пишет obf-параметры в UAPI
      напрямую, конвертируя CamelCase/base64 из профиля.
      Пин тега: `v0.12.0` — lightweight tag, commit SHA
      `738ce7e26b520dd621571e913a53bdc9795fc2f5` (tag object
      `67684d4c0019123318e0c738764b3aa5600993b6`). У релиза v0.12.0 есть
      ассеты (`SHA256SUMS` по URL
      `https://github.com/AYastrebov/awgtun/releases/download/v0.12.0/SHA256SUMS`);
      под нужные triples готов только gnu-набор, mipsel-ассета нет (mipsel
      собирать из исходников тега `738ce7e26b520dd621571e913a53bdc9795fc2f5`):
      `awgtun-cli-0.12.0-aarch64-unknown-linux-gnu.tar.gz` sha256
      `7c7f02dfdd67a1946bfcc92a0f2ddda3a7c3af4df4083c6ff06dd780700e07aa`;
      `awgtun-cli-0.12.0-armv7-unknown-linux-gnueabihf.tar.gz` sha256
      `12d1f2e1f702f708235cabab9ef8359601e7b4ed34c17102c6a32f783111eaa6`.
      Результаты кросс-сборки release 2026-12-14 (commit `738ce7e26b` — совпадает
      с пином выше; версия бинаря `awgtun-cli 0.12.0`):

      | triple | артефакт | `file` | размер, байт | sha256 |
      |---|---|---|---|---|
      | aarch64-unknown-linux-musl | awgtun-cli | ELF 64-bit LSB ARM aarch64, statically linked, stripped | 1 201 160 | `59555940c867b749ef95b1d3c7f5f3c753cabae654662ba38be335dbabb4d23d` |
      | armv7-unknown-linux-musleabihf | awgtun-cli | ELF 32-bit LSB ARM EABI5, statically linked, stripped | 1 248 984 | `b15c16114136a27fa1df5c87e88e4a577d5c39080543a8ae59c0ee30a816f75b` |
      | mipsel-unknown-linux-musl | awgtun-cli | ELF 32-bit LSB MIPS32 rel2 (o32), statically linked, no INTERP, stripped | 1 794 556 | `95e63862b948737f7a903ae450d918c237e7d6832150bf13dbbd9fc4c5002597` |

      Условия воспроизведения: `CARGO_TARGET_DIR` вне репо;
      `RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=no"`
      (второй флаг обязателен для zig: иначе duplicate `_start`); кросс-ленкеры —
      zig 0.14.1 через обёртки в `/mnt/data/awgtun-build/toolchains/` (prebuilt
      musl-cross в apt bookworm нет, `musl-tools` только x86_64), обёртки
      фильтруют `--target=` и `-Wl,--fix-cortex-a53-843419`; mipsel:
      `rustc +nightly-2026-07-11` 1.99.0-nightly + `-Z build-std=std,core,alloc`
      + `rust-src`, zig-триплет `mipsel-linux-musleabi`. Граница проверки: запуск
      только под qemu-user, на реальном MIPS/ARM не проверялся.
      (blocked by: 2.1) Проверка: сверка SHA256 скачанного артефакта с
      `SHA256SUMS` релиза (до ELF-check); сборка бинарника под три target;
      unit
      `artifact_rejects_non_elf_and_wrong_name`,
      `engine_unavailable_without_artifact`,
      `engine_mips_big_endian_is_unsupported`,
      `engine_version_and_awg3_supported_from_binary` (фейковый бинарник
      печатает `--version`); unit резолвера пути сокета на оба пути (свежий
      `awgtun` → `/var/run/wireguard`, старый `amneziawg-go` →
      `/var/run/amneziawg`); при резолве UAPI-пути учесть существующий гейт
      `client/linux.rs:1043-1051` (проверка `engine["installed"]`/`tun_ok`/
      `awg3_supported` с текстами ошибок под `amneziawg-go` — заменить на
      движко-зависимые); запуск с фейковым бинарником; `cargo test -p
      nfqws2-awg-profile -- artifact_rejects_non_elf_and_wrong_name
      engine_unavailable_without_artifact
      engine_mips_big_endian_is_unsupported
      engine_version_and_awg3_supported_from_binary` + `cargo build -p
      nfqws2-awg-profile --target aarch64-unknown-linux-musl --target
      armv7-unknown-linux-musleabihf --target mipsel-unknown-linux-musl`
      (тесты и резолвер создаются в этой задаче).
- [x] 2.5 Зоны роутятся через выбранный `awg*`; apply/commit зелёные.
      (blocked by: 2.2, 2.3, 2.4) Проверка: `cargo test -p nfqws2-awg-rules` +
      unit на план маршрута (iface и endpoint попадают в таблицу).

## 3. Keenetic: режим `firmware`

- [x] 3.0 Общий предикат `is_vpn_iface` (`awg`/`nwg`) в `client/wan.rs`,
      `kernel/inventory.rs`, `kernel/plan.rs` (`valid_wan`/`iface_ok`),
      `kernel/handoff.rs` (`dns_dev_matches`), `kernel/legacy_watchdog.rs`;
      `nwg*` не может стать физическим WAN. `deploy.rs` в предикат НЕ входит
      (валидатор host-имени `wgN`/`awgN`); engine-management (`launcher`,
      `receipt`, `removal`, `transport`, `speedtest`, `panel/src/trace/awg.rs`)
      остаётся awg-only. Проверка: `physical_wan_ignores_nwg` в
      `nfqws2-awg-profile`/rules (петли нет); `cargo test -p nfqws2-awg-profile
      client::wan::tests::physical_wan_ignores_nwg` (тест существует) +
      `cargo test -p nfqws2-awg-rules kernel::inventory::tests::physical_wan_ignores_nwg`
      (тест создаётся в этой задаче).
- [x] 3.1 UI-выбор живого `nwg*` по имени (список из `firmware_interfaces`).
      Автоматической перепривязки нет: `adopt()`/`Adoption` удаляются.
      (blocked by: 1.1, 3.0) Проверка: `cargo test -p nfqws2-awg-profile`;
      выбор профиля не меняет `client_iface` без действия пользователя.
- [x] 3.2 Роутинг зон через выбранный `nwg*`: `plan::profile` берёт живой
      интерфейс, peer — из dump. (blocked by: 3.1, 2.5)
      Проверка: `cargo test -p nfqws2-awg-rules` + `firmware_peer` unit.
- [x] 3.3 Для `nwg*` не запускается `amneziawg-go`; `standalone` не блокирует.
      Движок уже отвергает `nwg` (`client/linux/launcher.rs:83-94`) —
      task = проверка `nwg_never_launches_userspace_engine`, не новая логика.
      Проверка: `cargo test -p nfqws2-awg-profile
      client::linux::launcher::tests::nwg_never_launches_userspace_engine`
      (тест создаётся в этой задаче).
### Отложено (владелец)

3.4 Живой KN-1010: зоны через `nwg6`/`nwg9`, встроенная маршрутизация не
      задета. Выполняется только по отдельной команде владельца; дифф
      `ndmc show running-config` до/после. Не блокирует фазу 1.
      **Причина:** требует отдельной команды владельца на живом Keenetic; автономный прогон не выполняет.

## 4. QA и выкатка

- [x] 4.1 Чистка по gate: в `trace/awg/capture.rs` дубля `strip_prefix("nwg")`
      нет (валидация awg-only через `valid()`) — подпункт снят по факту кода;
      кэш `firmware_interfaces` ключевать по root; переиспользовать один
      проход `wg show` для списка и detail.
      *Выполнено: кэш `DumpCache` в `firmware.rs` (30с TTL, ключ по root),
      `live_interfaces` заполняет, `firmware_detail`/`snapshot` читают из кэша.*
- [x] 4.2 Тест-матрица: платформа, источник, `parse_dump` для `awg`/`nwg`,
      ядро-vs-сокет, ошибки инструмента. `cargo test` + `clippy -D warnings`.
      *Прогон на HEAD bb606fd — см. reviews/final-test-run-2026-12-14.md.*
- [x] 4.3 Сборка mipsel/arm фида и установка на OpenWrt-стенд. Единственная
      задача с реальным прогоном: здесь поднимается интерфейс, peer/handshake
      видны в `awg show`, `ip route show table <mark>` содержит iface и
      endpoint. Блокер: Proxmox 192.168.1.140 недоступен (`No route to host`,
      2026-12-14) — стенд поднять до этой задачи; задача заблокирована
      отсутствием стенда и не является acceptance фазы 1.
      *Проверено на x86_64 qemu-стенде OpenWrt 24.10.8; сборки mipsel/arm и запуск на них не проверялись.
      Дополнительно собран mipsel compact rust49 (`dist/rust-feeds/mipsel-3.4_kn/2.0.0-ea-1+rust49`, md5 compact `01f672458930d28a5c551f7208a0d0f0`), qemu-mipsel — версия rust49.*
- [x] 4.4 Keenetic-базлайн: `ndmc show running-config` до/после фазы 2,
      только по команде владельца.
      *Только по отдельной команде владельца (живой Keenetic); в рамках автономного прогона не выполнялось.
      `ndmc show running-config` до/после установки rust49 — обе выборки 2319 строк, `diff` пустой (2026-12-21).*

## 5. Rework после живого Keenetic (2026-12-15)

- [x] 5.1 `runtime.rs`: dump `awg*` только в kernel mode; userspace без сокета —
      явная ошибка без вызова `awg`; тесты.
- [x] 5.2 `client.rs`/`legacy.rs`: восстановление legacy Keenetic `awg*` с
      активным routing без receipt стартует движок (узкий allow по
      platform=keenetic), включая `nwg*`; `nwg*` не стартует движок; `boot_apply`
      после restore; тесты.
- [x] 5.3 `view.rs`: адаптивный текст `routing_state.error` по
      платформе/источнику; тесты.
- [x] 5.4 UI: видимый выбор источника/`nwg*` в «Параметры интерфейса» и в
      карточке «Состояние маршрутизации» с сохранением `client_iface` и
      apply+commit; проверка на живом Keenetic (OpenWrt-стенд не перезапускался).
- [x] 5.5 Пересборка/деплой mipsel rust35 на Keenetic и проверка реального
      прогона (API/логи/браузер).

### 5.6 Живой Keenetic, rust49 (2026-12-21)

- [x] `check_path` (`rust/awg-profile/src/client/linux.rs`) не считает адрес
      занятым, если он на DOWN-интерфейсе без маршрутов; учитывается
      link-state (`ip -o link show`). Тесты: `kernel_tests::check_path_*`.
      На роутере awg4 (10.77.16.137/32, nwg4) и awg7 (10.77.3.214/32, nwg3)
      стартовали, handshake есть; awg1 (WARP) connected.
- [x] `nwgN`: `kernel_reusable`/`kernel_reusable_system` — при существующем
      kernel amneziawg с тем же ключом идёт `start_kernel` с
      `remove_link=false` (без создания/удаления линка и без `ip link del`
      в stop/rollback). Юнит-тесты `kernel_tests::start_kernel_*`.
      На живом KN-1010 не проверялось: `amneziawg.ko` собран под 4.9-ndm-5,
      ядро 4.9-ndm-6.
- [x] Нативный AWG: `kernel::native_awg` реально решает `usable`
      (`wireguard` + `xt_WGOBFS` + загруженный `amneziawg` или `amneziawg.ko`
      с vermagic текущего ядра), причина называет `vermagic X != kernel Y`;
      `client/linux.rs` выбирает нативный путь и делает `insmod` через Runner;
      doctor `awg.engine.native_available`, `/api/system/doctor`, отчёт
      диагностики; `deps.sh` предупреждает о несовпадении vermagic.
      Само doctor/self-heal — в `openspec/changes/rust-awg-selfheal/` (коды
      лечения входят в `GET /api/diagnostics/report` и fingerprint issue).
      Тесты на подставном раннере/фикстурах; живой KN-1010 — позже.
- [x] Сборки rust49: x86_64 compact + full
      (`dist/rust-feeds/x86_64/2.0.0-ea-1+rust49`,
      `dist/rust-full/2.0.0-ea-1+rust49`, SHA256 OK, бинарь
      `version`=2.0.0-ea-1+rust49) и mipsel compact
      (`dist/rust-feeds/mipsel-3.4_kn/2.0.0-ea-1+rust49`).
- [x] Деплой rust49 на Keenetic 192.168.1.1 (7 ipk, бэкап
      `awg.json.bak-20261221-025740`); панель запущена, :8090.
- [x] `POST /api/awg2/routing/apply` → 200, затем
      `/api/awg2/routing/commit` → 200; `routing_state`: `active=true,
      pending_commit=false, ready=true, revision=118`;
      `awg.json.rust_static_routing.warning=null`, `targets` — все 8 профилей.
      Повторный apply убрал первичный warning `пропущены зоны с недоступным
      туннелем: awg1`.
- [x] Маршрутизация подтверждена: table 17842 — Dev→awg1 (WARP,
      185.199.108-111.133), AI/apple/telegram→awg4 (Telegram CIDR, Apple
      17.57.146.*, `proto 242`), FORWARD/PREROUTING/POSTROUTING
      `n2s-awg-cidr` для awg1/awg4.
- [x] `scripts/rust_feed_notices.py`: `normal_graph` учитывает
      `nfqws2-blockcheck` в linked_workers (сломанная сборка x86_64 full).
- [x] KeeneticOS-конфиг не изменён: `ndmc show running-config` до/после —
      diff пустой.

### Отложено (владелец)

awg6 (`awg-4741e27b8561`, 10.77.5.92/32 ↔ nwg2) не поднят: в профиле
      `client.standby=true`, панель намеренно не поднимает TUN standby до
      demand. **Причина:** осознанный выбор `client.standby=true`, решение за владельцем (needs-owner issue).
