# Changelog

Все заметные изменения проекта. Формат — [Keep a Changelog](https://keepachangelog.com/ru/),
версионирование приближено к SemVer.

## [Unreleased]

### Doctor и маршрутизация: всё лечится и применяется автоматически

- Все проверки doctor помечены `auto: true` и лечатся панелью на старте и в 60-с фоновом цикле: чужие `amneziawg-go`/лишние процессы панели, устаревший модуль ядра (карантин), конфликт адресов (`foreign_owner`), повреждённый `awg.json` (бэкап + восстановление), висящие `active_id`, `orphan_route`/`orphan_socket`, Go-hooks. GET остаётся read-only, POST `/apply` сохранён для совместимости.
- Сохранённая включённая маршрутизация применяется автоматически даже без receipt (`boot_apply_needed` больше не требует `owns_routing`); актуальная готовая ревизия не переприменяется каждые 30 с, отстающая/неготовая — применяется.
- Включённая динамическая зона без адресов больше не даёт ложный `warning: ["awg1"]`; пустой `skipped` очищает warning и `rust_static_routing.warning`.
- В UI убраны ручные кнопки «Применить маршруты»/«Исправить» и подтверждения: `DoctorStatus` только опрашивает статус и показывает авто-лечение, `AWG2` сообщает об автоматическом применении.
- Обёртка Mihomo для внешнего бинарника (`rust/mihomo`, `/api/mihomo/*`, цель правил) удалена в change `rust-multiprotocol`: крейт `nfqws2-mihomo`, `rust/panel/src/mihomo.rs` и зависимости выписаны из панели, фида и сборки; данные `<data>/mihomo/*` не трогаются (остаются read-only архивом). Go-движок из `rust-release.yml`, legacy `release.yml`, `build-engine.*`, `rust/engine-overlay` и Go-инструкции из README удалены ранее. `awgtun-cli` передаётся в сборку фида. VPS-деплой AWG 3.1 по-прежнему использует `amneziawg-go` — см. эскалацию `E-vps-awgtun-bootstrap` (статус OPEN, не трогать).

### Процесс: sync закрывает завершённые story и epic

- `scripts/agent/sync_entities.py` выводит завершённость story и epic из задач: story закрывается, когда отмечены все её `[x]`, epic — когда отмечены все задачи change; снятие `[x]` переоткрывает. Заголовки `## ...` без задач (например «Зависимости») больше не создают story-issue. Повторный sync не планирует вечную labels-операцию из-за лейблов конвейера (`agent:*`, `escalation`, `status`).
- Аудит `openspec.stale` не считает owner-gated задачи («по команде владельца») причиной зависшего change.

### Прокси-подключения: крейт `nfqws2-proxy`, модуль `proxy` и API `/api/proxy/*`

- Новый крейт `rust/proxy` (`nfqws2-proxy`, бинар `n2s-proxy`) — чистый Rust-клиент
  без Go, BoringSSL и aws-lc (TLS через `rustls`/`ring`, REALITY через
  `shaped-rustls`, Hysteria2 на `quinn`/`h3` + `rustls`-ring):
  - VLESS (TLS + REALITY): UUID, фиксированный X25519 (custom `SupportedKxGroup`),
    32-байтовый `session_id`, финализатор запечатывает сессию AES-256-GCM с
    `auth_key = HKDF-SHA256(shared, salt=client_random[..20], info="REALITY")`,
    проверка Ed25519-листа сертификата через `HMAC-SHA512(auth_key, pubkey)`
    (или SPKI); fallback WebPKI/insecure. **Известное ограничение:** REALITY не
    проверен против живого Xray-сервера.
  - Trojan TLS: рукопей SHA224(password) hex + CRLF + команда 1 + ATYP+адрес+порт;
    ответ — только данные; **UDP ASSERT не поддерживается.**
  - Shadowsocks classic AEAD: `aes-128-gcm`, `aes-256-gcm`,
    `chacha20-ietf-poly1305`; ключ EVP_BytesToKey (MD5), субключ HKDF-SHA1,
    чанки `[len u16 BE][tag][payload][tag]`, nonce — LE счётчик. SS2022 и
    `plugin=` отвергаются явной ошибкой.
  - Hysteria2: auth `POST https://hysteria/auth` с заголовками
    `Hysteria-Auth`/`Hysteria-CC-RX`/`Hysteria-Padding` и статусом 233;
    TCP через raw QUIC bidi stream (varint 0x401, `host:port`, padding),
    а не CONNECT/ATYP; Salamander obfs BLAKE2b-256; нет UDP relay,
    pinSHA256 и per-packet hopping.
- Новый модуль панели `proxy` (бинарник `n2s-proxy`, фид-пакет
  `nfqws2-strategy-proxy`) в реестре модулей
  (`rust/panel/src/modules/registry.rs`, `feed_package`, `version_args:
  ["--version"]`, парсер `n2s-proxy <ver>`).
- API панели: `GET /api/proxy/status`, `GET/POST /api/proxy/connections`,
  `PUT/DELETE /api/proxy/connections/{id}`, `POST /api/proxy/active {id|null}`,
  `POST /api/proxy/import {text}`, `GET/POST /api/proxy/subscriptions`,
  `DELETE /api/proxy/subscriptions/{id}`,
  `POST /api/proxy/subscriptions/{id}/refresh`, `POST /api/proxy/apply`.
- Конфиг `<data>/proxy.json` (0600, атомарная запись), подписки
  `<data>/proxy-subscriptions.json` (0600), состояние `<data>/proxy-state.json`.
  Секреты маскируются в ответах API (`uri_masked`, `url_masked`), URI-парсер
  vless/trojan/ss/hy2/hysteria2 валидирует в панели. Подписки только http/https,
  тело ≤2 MiB, таймаут 15 с, максимум 3 редиректа, URL маскируется.
- Сборка фида упаковывает `n2s-proxy`
  (`scripts/build-rust-compact.sh` передаёт `--proxy`,
  `scripts/build-compact-feed.py` версионирует/пинит SHA-256 и проверяет ELF).

### Маршрутизация в proxy

- `awg-rules`: цель `route: "proxy"` без `tunnel_id` (не `tunnel` в
  `direction()`), синтетическая `Target::Proxy`; nft таблица `inet n2s_proxy`
  (только TCP): цепочка `prerouting` — `meta mark set 0x80000` и
  `tproxy ... to :7893`, цепочка `output` — **только** `meta mark set 0x80000`
  (`tproxy` в output ядро отклоняет); `ip rule` pref 70 lookup table 17841 с
  `fwmark 0x80000` **без маски** `0xff000000`; `ip route add local default dev
  lo table 17841` (v4/v6). Применение/откат/проверка/инвентарь реальны
  (не только план); доктор лечит расхождения для зон `route: "proxy"`.
- Исправления прокси (`nfqws2-proxy`):
  - Trojan — не ждёт ответного hash от сервера;
  - URI/SIP002 — base64url без padding, legacy `ss`, IPv6 `[addr]:port`,
    хвостовой `/`, percent-decoding userinfo/query как UTF-8 и `+` в query;
  - hy2 `insecure=1`, vless `security=none` без TLS, валидация pbk/sid;
  - TLS: `allowInsecure` только явный флаг пользователя, NoopVerifier отдаёт
    полный список signature schemes, RSA self-signed с allowInsecure допускается;
  - state/SIGHUP — атомарная запись `<data>/proxy-state.json` 0600 со схемой
    `{pid,updated_at,active_uri_id,listen,connections,last_error}`, SIGHUP
    влияет на новые соединения;
  - подписки — refresh импортирует/обновляет подключения, автообновление по
    `interval_hours` (enabled, не чаще раза в минуту), `last_error` без секретов;
  - TPROXY IPv4/IPv6 — `IP_TRANSPARENT`/`IPV6_TRANSPARENT` и
    `getsockname()` (IPv4 без реверса байт), ошибки setsockopt не глотаются;
  - REALITY — ClientVer `[26,12,31]`, HMAC mismatch уходит в WebPKI/insecure;
  - панель — атомарная запись 0600 под мьютексом, rollback при ошибке
    рестарта, валидация URI без секретов, импорт подписок с SIGHUP и
    автообновление.

### Rust-only чистка поставки: убраны Mihomo и n2s-awg-engine

- Убран Mihomo (Go-бинарь) из реестра модулей, фида (`scripts/build-compact-feed.py`), сборки (`scripts/build-rust-compact.sh`, `rust-release.yml`/`compact.yml`), packaging (`packaging/compact/deps.sh`) и UI (`frontend/src/config/nav.tsx`, удалена страница `frontend/src/features/mihomo`). Бинарь mihomo не попадает в фид, релиз и установку.
- Убран мёртвый стаб-движок `n2s-awg-engine` из реестра (`rust/panel/src/modules/registry.rs`), из сборки и фида. Единственный Rust-движок AWG — `awgtun-cli` (пакет `nfqws2-strategy-awgtun`); в UI подписан как «Движок AmneziaWG (Rust, awgtun-cli)».
- `deps.sh` больше не ставит `amneziawg-go`; AWG-движок выбирается только из нативного пути прошивки или `awgtun-cli`.

### Живой роутер: восстановление туннелей и маршрутов

- Восстановление WARP выполняет полный перебор endpoint только на первой попытке (`r.attempts == 0`), повторные попытки используют уже выбранный endpoint: менеджер туннелей больше не занят ~30 с на каждом проходе и проверка соединения не отвечает «менеджер туннелей занят».
- Восстановление и применение маршрутов считают туннель с истёкшим рукопожатием («нет свежего рукопожатия») недоступным для `skip_dead`: при наличии живых зон такая мёртвая зона пропускается с предупреждением, а полностью мёртвый план по-прежнему отвергается без тихого сброса маршрутов и FIB.
- Повторяющаяся ошибка `применение маршрутов` пишется в лог один раз до смены текста или успешного применения, чтобы мёртвые туннели не засоряли журнал каждые 30 секунд.
- Установка hook-скрипта защиты PPE на каждый маршрут больше не падает с `/opt/bin/sh exit status: 1`, если сохранённая запись владения уже получила новый `id`, а на диске остался прежний управляемый hook: файл с маркером `# nfqws2-strategy rust PPE ` заменяется атомарно, чужие файлы по-прежнему не трогаются.

### Основная цель зафиксирована: Rust-only панель для роутеров от 256 МБ ОЗУ

- `PROJECT.md`, `docs/goal.md`, `openspec/project.md`, ADR 0013: только Rust-бинари и пакеты (кроме `nfqws2` как есть); AWG — нативный путь прошивки при поддержке амнезийных параметров, иначе Rust-движок; управление пакетами/модулями, протоколами и маршрутизацией по `.dat`-спискам.

### Модули: доступная версия и обновление из фида канала

- `GET /api/modules` и ответы `POST /api/modules/{id}/{install,update,enabled}` заполняют `available_version` из фида канала панели (`opkg update` + `list-upgradable` для opkg, `apk list --upgradable` для apk); при недоступном фиде поле пустое, ошибка детекта не выставляется.
- `POST /api/modules/{id}/update` теперь проходит гейт `state=update_available`: установленный более старый пакет фида показывает `update_available` и обновляется до версии фида; при актуальной версии обновление по-прежнему 409.

### Модули: живой дизайн API `/api/modules` и файла состояния

- `openspec/design/architecture.md` — раздел «Реестр модулей», `data-model.md` — формат `<data>/modules.json` (поле `modules`), `map.md` — путь `rust/panel/src/modules`.

### Модули: UI секции «Модули» для всех модулей реестра

- Секция «Модули» группирует карточки по типу: «Бинари» и «Пакеты» (`frontend/src/features/modules/Modules.tsx`).
- Отключение активного бинарного демона (`ready`/`update_available`/`unknown`, включён) спрашивает подтверждение через `confirmDialog`.
- Ответ 409 от `/api/modules/{id}/{install,update}` (например, «установка уже запущена») показывается понятной ошибкой с просьбой повторить позже; ошибки установки/обновления отображаются в секции.

### Модули: опциональные пакеты `trace`, `tgws`, `geo` в реестре

- В `REGISTRY` добавлены пакетные модули (`kind=Package`): `trace`, `tgws`, `geo` с фид-пакетами `nfqws2-strategy-trace|tgws|geo`.
- Детект `Package`-модуля — по исполнителю `modules/<id>/nfqws2-<id>` (исполняемый, непустой; проверка ELF), версия — установленный пакет фида (`opkg status`/`apk info -v`), иначе `state=unknown` + `sha256`; состояния `absent|ready|disabled|update_available|unknown|error` и флаг включённости (`POST /api/modules/{id}/enabled`) работают как у бинарных модулей.
- Установка `Package`-модулей идёт из фида без требования пути бинаря (`modules::http::install_target`); общая проверка исполнителя вынесена в `modules::state::verify_package_worker` и переиспользуется `packages::verify_module`. Preflight модули не дублирует.

### Модули: движки `n2s-awg-engine` и `awgtun-cli` в реестре

- В `REGISTRY` добавлены `n2s-awg-engine` (фид `nfqws2-strategy-awg-engine`, ресурс сборки `n2s-awg-engine`, release `awg-engine-linux-{arch}.tar.gz`) и `awgtun-cli` (фид `nfqws2-strategy-awgtun`); у обоих нет `--version`, версия берётся из пакета (`opkg status`/`apk info -v`), иначе `state=unknown` и поле `sha256` файла в статусе модуля.
- `POST /api/modules/{id}/enabled` для этих модулей обновляет флаг движка в `Runtime`; отключение исключает userspace-движок из `Runtime::engine_for` (`engine: none`, `reason: модуль отключён`), при наличии нативного пути/ядра выбирается альтернатива, а запуск AWG-профиля без альтернативы получает явную ошибку «модуль отключён».
- Установка модуля без пробы версии (`version_args`/`version_parser` отсутствуют) из ресурсов сборки больше не откатывается из-за `state=unknown` — ELF уже проверен.

### Модули: реестр дескрипторов и whitelist пакетов

- Новый модуль `rust/panel/src/modules/` (`Module`, `ModuleKind`, `REGISTRY` с `mihomo`, `registry_is_valid()`); подключён в `main.rs`.
- `packages::allowed()` разрешает пакеты из `REGISTRY` (`nfqws2-strategy-mihomo`) и по-прежнему отвергает чужие; список `MODULES` и поведение `compact` не изменены.
- Детект статуса модуля (`rust/panel/src/modules/state.rs`): поиск бинаря только в `module.paths` (whitelist `TRUSTED_PATHS` реестра, без сканирования глобального PATH), `check_elf` (`release_assets`), проба версии через `nfqws2_mihomo::Version::parse_from_output`, версия установленного фид-пакета через `opkg status`/`apk info` (`packages::find_manager`), состояния `absent|ready|disabled|update_available|unknown|error`, сравнение с доступной версией из фида через переиспользуемую `update::is_newer_version`. Юнит-тесты всех переходов состояний, парсинга версии, отсутствия версии (`unknown`) и отсутствия бинаря (`absent`) в `modules::state::tests`.
- Детект: `apk info -v` и версия после префикса `<pkg>-` (с ревизией), нормализация ревизии пакета (`-1`/`-r0`) перед `is_newer_version`, таймаут 2 с на пробу версии и `opkg`/`apk`, `ModuleStatus` по design §2 (`installed`, `source` = feed|release|build|manual|"", `error: String`).
- Хранилище флагов `<data>/modules.json` (`modules::storage`, 0600, атомарная запись tmp+rename через `Store::transaction`; отсутствие файла = модуль включён). `GET /api/modules` отдаёт поле `modules` (статусы из реестра) и сохраняет поле `packages` для `MissingModule.tsx`.
- `POST /api/modules/{id}/install` (`modules::http`, `modules::install`): установка `feed_package` модуля через `packages::find_manager`/`execute` (`opkg install` / `apk --update-cache add`); для opkg на время установки подключается фид канала панели (`feed_base_url`) и выполняется `opkg update` с возвратом исходного `opkg.conf`; недоступный фид — явная ошибка «фид недоступен», параллельная установка того же модуля — 409, неизвестный модуль — 404; после команды повторный детект. `TRUSTED_PATHS` дополнен `/opt/usr/bin` (туда фид кладёт `mihomo`).
- `POST /api/modules/{id}/install` — выбор источника `{"source":"feed"|"build"|"release"}` (по умолчанию первый доступный из `feed → build → release`); общий путь файловой установки `modules::install::{unpack_archive,install_file,install_build,install_release}` — SHA256 архива/файла (для ресурсов сборки — `SHA256SUMS` рядом), единственный файл в архиве, static ELF (`release_assets::check_static_elf`: `ET_EXEC`/`ET_DYN`, без `PT_INTERP`, есть `PT_LOAD`), лимит 64 МБ, атомарная замена `NamedTempFile::persist`; `awg_profiles/install.rs` переиспользует `unpack_archive` (поведение установки движка сохранено).
- `POST /api/modules/{id}/enabled` (`modules::http`, `modules::storage`): запись флага `enabled` в `<data>/modules.json` (0600, атомарная tmp+rename); отключённый модуль считается выключенным в `GET /api/modules` (`state=disabled` при наличии бинаря, `absent` — без), `GET /api/mihomo/status` при `enabled=false` возвращает «модуль отключён» и не запускает супервизор; включение без бинаря → `state=absent`.
- `POST /api/modules/{id}/install` — откат при ошибке (`modules::install::install_binary`): перед подменой бинаря сохраняется `<name>.prev-<ts>`, проверяется свободное место на разделе (`statvfs`), после установки делается проба версии (`state::detect_with` с `probe_version`); при `error`/`unknown`/`absent` файл откатывается на `.prev`, API отдаёт ошибку, `modules.json` не меняется. Успех удаляет `.prev`.
- `POST /api/modules/{id}/update` (`modules::http`): обновление только при `state=update_available` (сравнение `available_version` с установленной версией через `state::is_update_available` и `update::is_newer_version`, с нормализацией ревизии пакета); иначе 409 «обновление недоступно», неизвестный модуль — 404, параллельная операция — 409 «установка уже запущена», после установки — повторный детект.
- UI-секция «Модули» на вкладке «Система» (`frontend/src/features/modules/Modules.tsx`): карточки модулей из `GET /api/modules` — статус, версия/доступная версия, источник, переключатель «Включён» (`POST /api/modules/{id}/enabled`), кнопки «Установить» (`POST /api/modules/{id}/install`) и «Обновить» (`POST /api/modules/{id}/update` при `state=update_available`), busy-состояние на кнопке и отключение контролов на время операции, состояния загрузки/пустого списка/ошибки с повтором.

### AWG: awgtun-cli распознаётся по own_public_key в UAPI

- `rust/awg-profile/src/client/legacy.rs`: `reported_identity`/`matching_peer` принимают `own_public_key` из `get=1` awgtun-cli (там нет `private_key`), сверяя публичные ключи интерфейса и пира. Формат `private_key`+`public_key` для amneziawg-go и старых receipt-ов сохранён.
- Раньше запущенный `awgtun-cli` отбраковывался с «личность сохранённого процесса AWG не подтверждена», receipt не создавался, интерфейс и туннель не поднимались.

### AWG: исправлен запуск туннелей MIPS через awgtun-cli

- `awgtun-cli` для mipsel пересобран с `packaging/patches/awgtun-mips-tunsetiff.patch`: upstream подставляет x86-константу `TUNSETIFF = 0x400454ca`, а на MIPS нужен `libc::TUNSETIFF` (`0x800454ca`), иначе `ioctl` возвращает `EBADFD` и движок завершается с «движок AWG завершился до настройки».
- `scripts/build-compact-feed.py`: обновлён SHA256-пин mipsel `awgtun-cli` (`03f7986…`).
### Упаковка: определение архитектуры при установке через opkg

- `packaging/install.sh`, `packaging/bootstrap.sh`: если вложенный `opkg print-architecture` недоступен (postinst держит lock), архитектура читается из `/opt/etc/opkg.conf` / `/etc/opkg.conf` с выбором максимального приоритета.
- Для MIPS при неработающем GNU `od` порядок байт определяется через `dd` + BusyBox `od -b` по доступному `busybox`/`sh` (на Keenetic нет `/bin/busybox`), а не падением `cannot detect MIPS byte order`.
- `packaging/test-bootstrap.sh`: регрессионные проверки чтения `opkg.conf` и MIPS endian через BusyBox `od` для обоих скриптов.

### Doctor: фоновые находки и ошибки маршрутов пишутся в лог; ложные orphan-правила Keenetic

- `rust/panel/src/doctor.rs`: таймер раз в 60с теперь логирует новые находки doctor (с дедупликацией до смены/исчезновения) и ошибки `detect`, а не выбрасывает успешный отчёт.
- `rust/panel/src/awg_profiles.rs`: ошибка `routing_state` пишется в журнал `awg2` один раз до изменения текста; статус проверяется в фоне раз в 60с, даже если страница панели не открыта.
- `rust/awg-profile/src/doctor.rs`: `awg.rules.orphan_route` больше не считает своими правила и таблицы Keenetic (fwmark `0x0ffffxxx`, таблицы 4096+); проверяются только метки с битом 28 / `0xa` и таблицы 700, 4070, 828..998.
### AWG: запуск туннелей через awgtun-cli и восстановление маршрутов после старта

- Встроенным userspace-движком назначен установленный `awgtun-cli` (`awgtun` в `engine_order`) вместо нереализованного стаба `n2s-awg-engine`; `WG_SUDO=true` не даёт движку упасть на `getlogin()` без tty, `/var/run/wireguard` ведёт в `/var/run/amneziawg` для UAPI-сокета.
- Статус движка больше не показывает ложное «доступен новый движок» для не-Go бинарника; установка встроенного движка из архива отклоняется (обновляется пакетом `awgtun`).
- `boot_apply` восстанавливает сохранённую маршрутизацию только когда политика наша и запрошена (`owns_routing && routing_wanted`), а не наоборот.
- Отсутствие интерфейса (`ip link show` → exit 1) при выборе userspace-движка считается свободным именем.

### Process-entities: Projects v2 поля/связи в sync (process-entities 2.1)

- `scripts/agent/sync_entities.py`: задачи парсят аннотации `{status:..., dependsOn:...}` и выводят `Status:`/`DependsOn:` в управляемый блок issue; `add_to_project` принимает `fields` (best-effort, без scope `project` — пропуск с предупреждением).
- Тесты: `test_sync_entities.py` — парсинг `status`/`dependsOn` и их отражение в managed-блоке.

### Релиз: публикация фида не зависит от `/tmp` на self-hosted runner

- `.github/workflows/rust-release.yml`: шаг «Publish feed to gh-pages» клонирует `gh-pages` в `$RUNNER_TEMP/gh-pages.XXXXXX` с `TMPDIR=${{ runner.temp }}` — на раннере `/tmp` имеет режим `0700 root`, пользователь `runner` получал `mktemp: Permission denied`.
- `scripts/publish-rust-feed.sh`: значение по умолчанию для каталога фида берётся из `TMPDIR`, а не `/tmp/feed`.

### Релиз: воспроизводимый бинарь n2s-awg-engine и актуальные SHA256-пины

- `scripts/build-rust-compact.sh`, `.github/workflows/compact.yml`: для mipsel (`-Zbuild-std`) добавляются `--remap-path-prefix=<sysroot>=/rustc` и `--remap-path-prefix=<cargo_home>=/cargo` — в бинарь больше не попадают абсолютные пути `rust-src` (`RUSTUP_HOME`) и registry (`CARGO_HOME`), из-за которых self-hosted runner `rust-release.yml` и hosted CI получали хэш, отличный от пина, и dev/stable-фид не публиковался с 28.12.
- `scripts/build-compact-feed.py`: обновлены `AWG_ENGINE_SHA256` — mipsel (zig cc и muslsf-gcc), aarch64 и armv7 (профиль `LTO=false`, как в фид-сборках).
- `.github/workflows/compact.yml`: job `awg-engine` собирает движок с профилем фид-сборок и сверяет хэши всех трёх архитектур с `AWG_ENGINE_SHA256` на каждом PR.
- `scripts/agent/hygiene.py`: правило C23 — изменение `rust/awg-engine` требует обновления пинов в том же PR; `docs/release-policy.md` описывает процесс и фактическое состояние bootstrap `main`.

### AWG: ротация WARP endpoint больше не блокирует переподключение именованных туннелей

- `Generation` (`rust/awg-rules/src/sources.rs`) получила поле `format`; новая версия не включает endpoint/fingerprint подключений в хэш поколения локальных источников, поэтому смена endpoint (автозамена WARP в обход routed-commit) больше не ломает `validate_named_reconnect` и `local_sources_changed`. Старый штамп формата 0 мигрирует однократным `ReloadSources` (`can_replace_in`), проверки `validate_named_reconnect`/`rebind_local_sources` идут через `Generation::matches`.
- `apply_attempt` (`rust/awg-profile/src/client/supervisor/named_reconnect.rs`): ошибка предусловия (`check_recovery_row`, `validate`, `refresh`, чтение/старт) теперь списывает попытку через `attempted`, включая backoff, а `WouldBlock` не пишется в журнал событий как «переподключение AWG: operation would block».
- Тесты: `endpoint_edit_outside_commit_keeps_generation_and_heals_legacy`, `named_watchdog_validate_wouldblock_spends_attempt_for_backoff`; `setup_named` больше не перештамповывает `local_sources` вручную.

### AWG: удалены последние упоминания Go-движка из кода (пункт 4.2 change `rust-awg-selfheal`)

- `engine_order` (`rust/awg-profile/src/engine_order.rs`) больше не принимает `amneziawg-go`: допустимы только `firmware` и `awgtun`; старый сохранённый порядок с Go невалиден и сводится к default `["firmware", "awgtun"]`. `select_engine_ordered`/`start_router` больше не матчат Go-движок.
- `rust/config/src/paths.rs`: маркер legacy-раскладки OpenWrt учитывает и `amneziawg-go` (старые установки), и `n2s-awg-engine`; в аварийных Go-путях оставлены compat-упоминания (handoff старого Go-процесса, VPS deploy, разбор Go buildinfo, детектор `awg.engine.foreign_go`).
- Тесты и комментарии обновлены под Rust-движок `n2s-awg-engine`.

### AWG: матрица выбора движка + тест статуса роутера (пункт 4.2.1 change `rust-awg-engine`)

- `docs/contracts.md`: матрица «платформа/натив/ядро → движок» (`native-firmware` / `rust-userspace` / `kernel` / `none`) с причинами (`reason`), отдаваемыми в `GET /api/awg2` (`rust/awg-profile/src/runtime.rs::engine_for`).
- Тесты: `engine_for_openwrt_without_kernel_picks_rust_userspace`, `engine_for_openwrt_without_kernel_and_artifact_reports_none`.

### AWG: профиль 3.1 на прошивке без поддержки → Rust-движок (пункт 4.1.2 change `rust-awg-selfheal`)

- `rust/awg-profile/src/runtime.rs`: при выборе `RustUserspace` (`engine_for`) устанавливается `awg3_supported = true` — Rust-движок `n2s-awg-engine` поддерживает протокол AWG 3.1; иначе профиль 3.1 отвергается на запуске (`client/linux.rs:2253`), хотя именно на Rust-движок падает выбор, когда прошивка не поддерживает профиль. Тест: `engine_for_openwrt_without_kernel_picks_rust_userspace` (теперь также проверяет `awg3_supported`).


### AWG: конфликт интерфейса/таблицы mihomo — явная ошибка плана (пункт 4.1.2 change `rust-awg-engine`)

- `Plan::validate` (`rust/awg-rules/src/kernel/plan.rs`): mihomo-цель с именем `awg*`/`nwg*` и режим `fwmark` с нулевой, общей с AWG/Keenetic меткой (`0x3ff00000`) или `MIHOMO_MARK` возвращают ошибку плана вместо тихого конфликта таблиц. Тест: `mihomo_conflicting_interface_name_or_table_is_plan_error`.

### AWG: импорт/экспорт профилей с прошивкой (пункт 3.5.2 change `rust-awg-selfheal`)

- `POST /api/awg2/firmware/import` (`rust/panel/src/awg_profiles.rs`): по `iface=nwgN` и `confirm=true` читает `interface WireguardN` из `ndmc show running-config`, создаёт профиль (`iface_source=firmware`, `client_iface=nwgN`, `firmware_link`, ключи/endpoint/обфускация/keepalive/MTU, состояние `enabled`); дубль по ключу отклоняется. `profile_from_config` — `rust/awg-profile/src/firmware_merge.rs`.
- `POST /api/awg2/firmware/export` (`{server_id, confirm}`): конфликты `linked`/`endpoint_conflict`/`address_conflict` отклоняются, выбирается свободный слот `WireguardN` и адрес из пула, затем транзакция `ndmc` с rollback; прочитанная назад через `show running-config` обфускация сверяется с профилем (при отказе — удаление слота, ошибка «прошивка не поддерживает профиль AWG»); при успехе профиль привязывается к `nwgN`. Дифф в ответе редактирует ключи. Оба маршрута требуют `confirm=true` и платформу Keenetic.
- Матрица конфликтов §2.4 расширена в `merge_report_with_configs` (`GET /api/awg2/firmware/merge`): `address_conflict` по адресу `WireguardN` и признак `dormant_candidate` для выключенного туннеля без трафика. Тесты: `firmware_merge::tests::firmware_*`, `firmware::merge_report_tests::merge_report_address_conflict_with_firmware_interface`, `merge_report_marks_down_idle_firmware_tunnel_dormant`, `awg_profiles::tests::firmware_import_export_require_confirm_and_keenetic`.

### AWG: проверка свободы имени перед созданием `awgN` (пункт 2.4.1 change `rust-awg-engine`)

- Перед запуском userspace-движка (`rust/awg-profile/src/client/linux.rs`, `start_router`) вызывается `check_interface` (`rust/awg-engine/src/iface_check.rs`): `/sys/class/net/<iface>` не должен существовать, сокет не занят (`ip link show` через `Runner`), маркер владельца `<root>/var/run/amneziawg/<iface>.n2s-owner` свободен. Чужой/занятый интерфейс → явная ошибка, без удаления и без перепривязки; `nwg*` никогда не трогается. Тесты: `engine_refuses_foreign_interface`, `engine_skips_occupied_name`, `nwg_interface_never_checked` в `rust/awg-engine/tests/iface.rs`.

### AWG: отчёт слияния профилей и туннелей прошивки (пункт 3.5.1 change `rust-awg-selfheal`)

- `merge_report` (`rust/awg-profile/src/firmware.rs`) и `GET /api/awg2/firmware/merge` (`rust/panel/src/awg_profiles.rs`): read-only отчёт `linked`/`conflicts`/`importable`/`exportable` по профилям панели и живым `nwg*` (связь по `public_key`, фолбэк по хосту endpoint; тот же endpoint с другим ключом — `endpoint_conflict`). Тесты: `firmware::merge_report_tests`, `awg_profiles::tests::firmware_merge_route_reports_empty_categories`.

### UI: канал обновлений stable/dev в настройках панели + гейт релиза

- `frontend/src/types/api.ts`: в `SystemSettings` добавлено поле `update_channel: "stable" | "dev"`.
- `frontend/src/features/system/System.tsx`: карточка «Канал обновлений» с `UpdateChannelPicker` (Stable/Dev, радиокнопки, описания, тост, busy-состояние, доступность через нативный `<input type="radio">`); сохранение через `POST /api/system/settings` с `{ update_channel }`.
- `frontend/src/components/layout/TopBar.tsx`: убран дублирующий `<select>` канала; текст модалки отката поправлен.
- `scripts/panel-smoke.sh`: новые проверки (`/api/auth/status`, `/api/system/settings`, `/api/update/status`, бэкап-список) и `N2S_REPORT` отчёт key=value (temp+mv, без секретов).
- `scripts/agent/release.py`: `validate_router_report` (format, PASS, failed=0, версия, свежесть 7 дней) и аргумент `release --router-report`; без отчёта release не запускается (кроме `--dry-run`).
- `scripts/agent/tests/test_release.py`: тесты `validate_router_report` и гейта release без отчёта.
- `docs/release-policy.md`: раздел «Flow канала» (dev = каждый push в n2s, stable = после гейта check.sh + router-смоука).

### AWG: транзакция `ndmc` с rollback (пункт 3.4.2 change `rust-awg-selfheal`)

- Модуль `firmware_merge` (`rust/awg-profile/src/firmware_merge.rs`): `transact` выполняет шаги `ndmc -c <cmd>` последовательно; при первой ошибке откатывает уже применённые шаги в обратном порядке (`rollback`-команды); возвращает дифф `show running-config` до/после. Тесты: `firmware_merge::tests` (подставной раннер).

### AWG: `iface_source` фиксируется при выборе пути прошивки (пункт 4.1.1 change `rust-awg-selfheal`)

- `start_router` (`rust/awg-profile/src/client/linux.rs`): после успешного `start_kernel` (путь прошивки/ядро, capability-проба пройдена) записывает `config.iface_source = "firmware"` для строки профиля в `awg.json`; если профиля нет в документе — тихий пропуск. Тест: `start_router_records_firmware_iface_source_when_native_used` в `rust/awg-profile/src/client/linux.rs`.

### Compact-панель: self-update на dev-канале (передача N2S_CHANNEL установщику)

- `install_cli` (`rust/panel/src/update/compact.rs`) теперь передаёт в `install.sh` переменную `N2S_CHANNEL` (берётся через `read_channel`, отфильтровано до `stable|dev`). Раньше канал не передавался, и `ensure_compact_feed()` перезаписывал feed на `stable`, из-за чего обновление с `update_channel: dev` падало с 404 на `gh-pages/stable`.


### AWG: выбор свободного слота `WireguardN` при экспорте профиля (пункт 3.4.1 change `rust-awg-selfheal`)

- `free_slot` (`rust/awg-profile/src/firmware_config.rs`): возвращает первый свободный номер слота `WireguardN` (0..=13) из `show running-config`; `None`, если все 14 слотов заняты. Занятые слоты берутся из блоков `interface WireguardN`; не-`Wireguard` интерфейсы и некорректные суффиксы игнорируются. Тесты: `firmware_config::tests::free_slot_*`.

### AWG: переаллокация дубликата адреса (пункт 3.3.2 change `rust-awg-selfheal`)

- `reallocate_duplicates` (`rust/awg-profile/src/address_pool.rs`): в группе профилей с одинаковым IP адрес сохраняет первый по документу, остальные получают первый свободный адрес своей `/24` из пула; меняется только IP в `peers[0].address` (`config` и `applied_config`), ключи и endpoint не трогаются. Подключено к лечению `awg.address.panel_collision` в doctor (`heal_panel_collision`, только с подтверждением, бэкап `awg.json` и запись в журнал). Тесты: `address_pool::tests::reallocate_duplicates_*`, `doctor::tests::panel_collision_heal_reallocates_duplicate_after_confirm`.

### AWG: пул свободных адресов `/24` (пункт 3.3.1 change `rust-awg-selfheal`)

- Модуль `address_pool` (`rust/awg-profile/src/address_pool.rs`): `Pool::occupied` собирает занятые адреса подсети `/24` из `ip -o addr show`, `allowed-ips` пиров `show running-config` и адресов профилей `awg.json`; `Pool::first_free` возвращает первый свободный хост `.1`–`.254` или `None`. Тесты: `address_pool::tests`.
### AWG: привязка профиля к `nwgN` на Keenetic (пункт 3.2.2 change `rust-awg-selfheal`)

- `apply_bindings` (`rust/awg-profile/src/firmware.rs`) при привязке профиля к живому туннелю прошивки `nwg*` записывает `server.config.firmware_link = { iface, peer_pubkey, linked_at }`; при уходе с `nwg*` ссылка очищается. `iface_source = firmware` отдаётся `platform_info` панели. Тесты: `firmware::binding_tests::keenetic_records_firmware_link_when_binding_to_nwg`, `awg_profiles::tests::keenetic_router_root_binds_profile_to_nwg_with_firmware_iface_source`.


### AWG: отказ ядра (EINVAL/EOPNOTSUPP) — явный выбор RustUserspace или причина (пункт 3.2.2 change `rust-awg-engine`)

- При отказе ядра применить профиль (`EINVAL`/`EOPNOTSUPP`) `start_router` больше не проваливается молча: выбор следующего движка идёт через `select_engine_ordered` (`RustUserspace` при наличии артефакта `n2s-awg-engine`, иначе ошибка с причиной «артефакт Rust-движка отсутствует»). Тест: `kernel_refusal_without_engine_artifact_reports_selection_reason`.
### AWG: поле `firmware_link` в модели профиля (пункт 3.1.1 change `rust-awg-selfheal`)

- Аддитивное поле `server.config.firmware_link = { iface, peer_pubkey, linked_at }` связывает профиль с живым туннелем прошивки (`nwg*`/`awg*`). Поле опционально: отсутствие не ошибка, старые документы валидны; при наличии валидируется форма (непустой `iface`, валидный Curve25519-ключ `peer_pubkey`, unix-время `linked_at`). Секреты в поле не хранятся.
- Доступ: `firmware_link(cfg)`, `set_firmware_link`, `clear_firmware_link`, `validate_firmware_link` в `rust/awg-profile/src/firmware.rs`; валидация входит в `validate_profile`. Тесты: `firmware::firmware_link_tests`.

### AWG: идентичность профиля при мерже с прошивкой (пункт 3.1.2 change `rust-awg-selfheal`)

- Связывание сохранённого профиля с живым туннелем прошивки (`nwg*`) ищется по первичному ключу пира (`public_key`); при несовпадении ключа — фолбэк по хосту endpoint (IP, порт игнорируется). Реализовано в `matching_interface` и `apply_bindings` (`rust/awg-profile/src/firmware.rs`); тест: `firmware::binding_tests::keenetic_binds_by_endpoint_host_when_key_mismatches`.

### AWG: preflight берёт выбор движка из `Runtime::engine` (пункт 2.5.2 change `rust-awg-engine`)

- `GET /api/system/preflight` (проверка `awg-engine`) больше не ссылается на `amneziawg-go`: движок и причина берутся из того же `select_engine`, что и запуск туннеля; при отсутствии артефакта `n2s-awg-engine` без нативного/ядерного пути отдаётся явная ошибка выбора движка «нужен kmod-amneziawg или встроенный Rust-движок».
- Тест `preflight_engine_absence_reports_selection_error` (mock Runner, пустой корень): `awg-engine` → `ok: false` с ошибкой выбора движка.

### AWG: кросс-сборка n2s-awg-engine под aarch64/armv7/mipsel (пункт 2.5.1 change `rust-awg-engine`)

- `scripts/build-rust-compact.sh` собирает `n2s-awg-engine` под те же три арки, что и панель, и передаёт бинарник в `build-compact-feed.py` (`--awg-engine`).
- `scripts/build-compact-feed.py` принимает `--awg-engine` с фиксированным SHA256 по арке и ELF-проверкой (`rust_release_elf.py`); CI-шаг `awg-engine` в `.github/workflows/compact.yml` собирает тарболы `n2s-awg-engine-<arch>.tar.gz` + `.sha256`.
- Тест preflight `preflight_engine_present_reports_rust_userspace` (`rust/awg-profile/tests/preflight_engine_present.rs`) с mock-раннером: наличие бинарника `n2s-awg-engine` в ресурсах сборки → `engine == "rust-userspace"`; отсутствие → `engine == "none"`, `Runner` не вызывается.

### AWG: парсер блока `interface WireguardN` из `ndmc show running-config` (пункт 3.2.1 change `rust-awg-selfheal`)

- `parse_running_config(text)` в `rust/awg-profile/src/firmware_config.rs` разбирает все блоки `interface WireguardN`: приватный ключ, `listen-port`, `mtu`, `description`, обфускацию `wireguard asc …` (Jc/Jmin/Jmax, S1..S4, H1..H4, I1..I5) и пиров (`endpoint`, `allowed-ips`, `preshared-key`, `persistent-keepalive-interval`). Блоки заканчиваются строкой `!`; не-Wireguard игнорируются. Тест: `firmware_config::tests`.

### AWG: отказ от Go-движка `amneziawg-go` (пункт 2.6.2 change `rust-awg-selfheal`)
- `docs/rust-native.md`: Go-движок больше не поддерживается — управление туннелями AWG доверено Rust-движку `awgtun` и интерфейсу прошивки/ядра (`awgtun` по умолчанию, `amneziawg-go` удалён из поставки и из кода; read-only детектор `awg.engine.foreign_go` остался в `GET /api/system/doctor` как отчёт `Manual`). Порядок и миграция с работы на Go зафиксированы в разделе «Отказ от Go-движка / миграция».

### AWG: NativeFirmware не запускает userspace-движок (пункт 2.4.2)

- `run_userspace_engine` при `EngineChoice::NativeFirmware` не вызывает `runner` и возвращает `None`; набор выполненных команд пуст. Добавлен интеграционный тест `native_firmware_does_not_start_engine` с mock `Runner`.

### AWG: движок n2s-awg-engine из ресурсов сборки (пункт 2.3.1)

- `Runtime::new`, install/unpack и конфиг панели берут имя бинарника движка из константы `ENGINE_BIN` (`n2s-awg-engine`), лаунчер запускает его с `-f` и больше не ищет `amneziawg-go`.

### AWG: конфликт имени nwg*/kernel — ошибка выбора движка (пункт 3.1.2)

- В `select_engine_ordered` (`rust/awg-profile/src/runtime.rs`) добавлена проверка: если `kernel=true` и среди `occupied` есть имя `nwg*`, возвращается `EngineChoice::None` с причиной "конфликт имени с nwg*/kernel" вместо тихого fallback на `KernelModule`.
- Добавлены unit-тесты: `nwg_interface_conflict_reports_engine_selection_error`, `nwg_occupied_without_kernel_falls_through`, `kernel_without_nwg_picks_kernel_module`.

### AWG: kmod-amneziawg — профиль проверяется перед выбором KernelModule (пункт 3.2.1 change `rust-awg-engine`)

- `kernel::profile_supported` (`rust/awg-profile/src/kernel.rs`) применяет профиль через `awg setconf`: rc=0 → профиль поддерживается (`KernelModule` без userspace), EINVAL/EOPNOTSUPP → не поддерживается. `Runtime::select_engine_probed` при загруженном модуле возвращает `KernelModule` только если профиль принят ядром, иначе — `RustUserspace` (есть артефакт `n2s-awg-engine`) или `None` с причиной «артефакт отсутствует» (краевой случай 3.2.2).
- Тесты: `runtime::tests::{kernel_module_when_awg_set_succeeds, kernel_unsupported_profile_falls_to_userspace, kernel_unsupported_profile_without_artifact_reports_none}` (mock Runner, фикстура `awg set`).

### Panel: Bound::bind устойчив к гонке на эфемерном порту

- **Bind не падает с AddrInUse при гонке TCP/UDP** (fix `fix-385-bound-bind`): `Bound::bind` при эфемерном порте (`port == 0`) перебиндит TCP на новый эфемерный порт и повторит UDP при `AddrInUse` (до 8 попыток); для фиксированного порта ошибка возвращается сразу. Публичный API не меняется.

### Panel: самовосстановление обновления при устаревшем бинарнике

- **Проверка обновления не падает на stale exe** (пункт 1 change `fix-compact-update-stale-binary`): `check()` теперь различает `StaleExe` (запущен старый удалённый бинарник, а на диске свежий — версия отдаётся, поле `restart_required: true`) и `NonCanonical` (реальная неканоничная установка → по-прежнему `update_help()`). Контракт полей `current`/`latest`/`available` не изменился.
- **Автоперезапуск сервиса** (пункт 2): при stale exe панель запускает `init_script restart` detached (`setsid`, stdin/stdout/stderr в null, `N2S_DAEMONIZED` убирается из env), не чаще раза в 60 с (маркер-файл `.compact-restart-guard`). Не запускается для неканоничной установки; ошибки игнорируются.
- **Helper от канонического бинарника** (пункт 3): `update()` запускает helper из канонического бинарника на диске (`StrategyBin` → `canonicalize`), fallback на `std::env::current_exe()`, если путь недоступен.
- **Таймаут install.sh** (пункт 4): `install_cli()` оборачивает выполнение install.sh в 15-минутный таймаут; при превышении — `kill` процесса, receipt → `error`, блокировка освобождается.
- **Самолечение зависшего helper/lock** (пункт 5): `status()` и `install_cli()` освобождают блокировку и переписывают receipt как `error`/`interrupted`, если запись `running` старше 15 мин или holder lock — наш helper `n2s-compact update` (PID через `/proc/locks`, проверка cmdline, `SIGTERM` → `SIGKILL`). Никогда не трогает чужие процессы.

### Universal proxy config

- **WG/AWG `.conf` и `wg://`/`wireguard://`/`awg://` → `type: wireguard`** (пункт 1.3.1): новые модули `rust/mihomo/src/convert/wg_conf.rs` и `wg_uri.rs` parсят WG и AmneziaWG 1/2/3/3.1 в узел mihomo `type: wireguard`; AWG-поля собираются под `amnezia-wg-option` с `version`. Неизвестные поля — ошибка с именем поля без значения секретов; ключи валидируются (base64 32 байта), порт 1..65535, лимит 64 KiБ. `mihomo -t` проверка отложена — бинарник mihomo не установлен в окружении.
- **URI-ссылки Shadowrocket vless/trojan/ss/hysteria2/mieru, OpenVPN `.ovpn`, TrustTunnel `.vpn`/ссылка** (пункт 1.4.1): новые модули `rust/mihomo/src/convert/{vless_uri,trojan_uri,ss_uri,hysteria2_uri,mieru_uri,ovpn,trusttunnel}.rs` парсят соответствующие форматы в узлы mihomo с белым списком параметров и полей, лимитом размера `.ovpn`/`.vpn` (2 MiB) и проверкой обязательных полей; секреты (пароли, ключи) не попадают в текст ошибок — только имена полей и правила. Позитивные и негативные фикстуры для каждого формата (61 тест).
- **Безопасный импорт документа** (пункт 1.2.1): `POST /api/mihomo/import` разбирает Mihomo/Clash YAML/JSON с лимитами размера (2 MiB) и глубины (32) без алиасов/анкоров, валидирует `mihomo -t`, сохраняет атомарно и возвращает предпросмотр имён/типов узлов без секретов; ошибки разбора не раскрывают значения полей.

- **ZIP-импорт с лимитами и слиянием узлов** (пункт 1.5.1): `POST /api/mihomo/import` по сигнатуре `PK\x03\x04`/`PK\x05\x06` парсит архив: не более 100 файлов, суммарный распакованный размер ≤ 10 MiB, отдельный файл ≤ 2 MiB; каждый файл разбирается своим конвертером (YAML/JSON, `.conf`, `.ovpn`, `.vpn`, URI-линк). Узлы объединяются через `merge_proxies`: управляющие символы в именах удаляются, конфликты имён разрешаются суффиксом ` #2`, ` #3`…, дубли по значимым полям не плодятся. Ошибки не содержат значений секретных полей. Тесты: merge, дублей, zip-бомбы.

- **Canonical document** (пункт 1.1.1 change `universal-proxy-config`): канонический документ `MihomoState` хранится в `<data>/mihomo/config.yaml` (0600), атомарная запись через `.tmp`, валидация через `mihomo -t -f`; secret-поля маскируются в логах ошибок; `GET /api/mihomo/config` читает состояние; `POST /api/mihomo/apply` применяет/reload с откатом.
- **API чтения/замены/экспорта** (пункт 1.1.2): `GET /api/mihomo/config` читает документ, `POST /api/mihomo/config` идемпотентно заменяет его с валидацией `mihomo -t -f` и откатом при ошибке, `GET /api/mihomo/export` отдаёт `config.yaml` вложением `mihomo.yaml` (no-store). Секреты маскируются в ошибках.
- **UI импорт/экспорт mihomo** (пункт 1.6.1 change `universal-proxy-config`): вкладка Mihomo получила кнопки «Импорт» и «Экспорт YAML». Импорт открывает модалку с выбором файла (YAML/JSON/ZIP), предпросмотром имён и типов узлов без секретов, разрешением конфликтов имён (суффикс ` #N`) и применением через `POST /api/mihomo/apply`. Экспорт скачивает `config.yaml` как `mihomo.yaml`. Проверено UI-тестом `MihomoContent shows import and export actions when running`.

### Panel: Mihomo импорт/экспорт — ui-checklist пройден (пункт 1.6.2 change `universal-proxy-config`)

- Пройден `ui-checklist` для модалки импорта/экспорта Mihomo: загрузка/ошибка/список узлов, занятые элементы отключаются с текстом процесса, пустой states deliberate, 375/768/1280 без горизонтального overflow (проверено в реальном браузере Chromium), тап-цель кнопки импорта 140×32 px, метки полей и фокус через нативный `<input>`/`<button>`, ошибка с `role="alert"`, секреты не показываются. Frontend `npm test -- --run` 372 passed, `npm run build:compact` зелёный.

### Universal proxy config — change завершён (пункт 1.7)

- `CHANGELOG.md` обновлён записями пунктов 1.1–1.6.2 change `universal-proxy-config` (WG/AWG/URI/.ovpn/TrustTunnel конвертеры, безопасный импорт документа, ZIP-импорт с слиянием, канонический документ, API чтения/замены/экспорта, UI импорт/экспорт, ui-checklist); пункт 1.7 выполнен — `scripts/agent/check.sh --fast` зелёный, эскалация `agents/escalations/E-openspec-next-universal-proxy-config-1-7.md` убрана.

### Mihomo

- **Подписки mihomo** (пункт 4.1.1 change `mihomo-rust`): URL провайдера +
  расписание обновления хранятся в `<data>/mihomo/subscriptions.json` (0600),
  ответ сохраняется в `<data>/mihomo/subscriptions/<id>.response` (0600).
  Секретные части URL маскируются (`secrets::mask_url`) перед записью в
  логи/трейс/UI. Сетевой запрос через curl мокируется в тестах.
  `GET/POST /api/mihomo/subscriptions`, `DELETE /api/mihomo/subscriptions/{id}`,
  `POST /api/mihomo/subscriptions/fetch-now`.
- **Вкладка mihomo в UI** (пункт 4.2.1 change `mihomo-rust`): статус
  (запущен/версия/ошибка), узлы, группы, правила, состояния загрузки,
  ошибки с повтором и пустых списков; пункт меню `Mihomo` в разделе
  «Сервисы».
- **Кнопка повтора mihomo не уходит в бесконечную занятость** (пункт 4.2.2 change `mihomo-rust`): при ручном обновлении статуса кнопка «Повторить» блокируется и показывает «Повторяю…», пока запрос не закончится (ui-checklist: busy control). Браузерная проверка не выполнялась в этом прогоне (пропущена, нет установленного puppeteer-core/node_modules для запуска тестов test_puppeteer*.mjs; chromium `/usr/bin/chromium` присутствует).
- **Пакет `nfqws2-strategy-mihomo`** (пункт 5.1.1 change `mihomo-rust`): компактный фид пакует официальный бинарник MetaCubeX/mihomo v1.19.36 с SHA256-пином по архитектуре (`aarch64`, `mipsel`; armv7 не пинуется — ELF без hard-float ABI-флага), проверкой статического ELF и зависимостью базового пакета. Доставка — `scripts/fetch-mihomo.sh` в `rust-release.yml` (`N2S_MIHOMO_BIN`).

### AWG-движок (Rust)

- **Zeroize приватных ключей и запрет вывода в логи** (пункт 2.1.3 change `rust-awg-engine`):
  приватный и preshared-ключи AWG живут в `SecretString` (`src/zeroize.rs`), `Debug`/`Display`
  выдают маску `***` вместо значения, а при `drop` буфер затирается нулями; ключ передаётся
  только по UAPI-сокету движку, никогда не попадая в логи/стderr. Тест `tests/zeroize.rs`
  проверяет, что ключ не попадает в отладочный вывод.
- **Каркас CLI `n2s-awg-engine`** (пункт 2.1.1 change `rust-awg-engine`): новый
  userspace- crate `rust/awg-engine` с бинарником `n2s-awg-engine`, `-f/--config`,
  `--socket PATH` и позиционный аргумент имени интерфейса AmneziaWG; 0 зависимостей,
  только stdlib; `--help` rc=0; unit-тесты на разбор аргументов в `src/main.rs`.
- **UAPI-протокол + TUN-устройство** (пункт 2.1.2 change `rust-awg-engine`): `src/uapi.rs`
  с парсером/сериализатором команд `get=1`/`set=1`/`listen_port`/`fwmark`,
  совместимым с `amneziawg-go` (`listen_port` не эмитится в `set=1`, см. задачу 5.1);
  `src/tun.rs` создаёт `/dev/net/tun` через `ioctl(TUNSETIFF)` и отдаёт имя
  интерфейса; unit-тесты фикстур `amneziawg-go` в `rust/awg-engine/tests/uapi.rs`.
- **Handshake Noise IKpsk2 + обфускация AWG** (пункт 2.2.1 change `rust-awg-engine`):
  `src/crypto.rs` реализует handshake Noise IKpsk2 через крейт `snow` (25519 +
  ChaChaPoly + BLAKE2s) с preshared-ключом на позиции 2 и обфускацию AWG
  (Jc/Jmin/Jmax/S1/S2/H1–H4): магические заголовки, junk-пакеты и padding
  handshake-пакетов. Вся криптография — через проверенные крейты
  (`snow`, `blake2`, `x25519-dalek`), самописной криптографии нет. Ключи не
  логируются (`SecretString` с маской `***`). Проверка: unit-тесты
  `rust/awg-engine/tests/crypto.rs` на тестовых векторах KDF/обфускации и
  сквозном handshake IKpsk2.
- **Data-транспорт, таймеры, переотправка** (пункт 2.2.2 change `rust-awg-engine`):
  `src/transport.rs` с `TransportSession` (шифрование/дешифрование через
  `snow::TransportState`) и `PeerTimers` (handshake/rekey/keepalive, счётчик
  переотправок). Проверка: loopback-тест двух экземпляров движка
  (handshake + ping-эхо) в `rust/awg-engine/tests/transport.rs`.
- **Ошибка при отсутствии артефакта** (пункт 2.3.2 change `rust-awg-engine`): отсутствие бинарника `n2s-awg-engine` даёт явную ошибку «движок недоступен для <арка>: артефакт n2s-awg-engine отсутствует, соберите выпуск для архитектуры <арка>» вместо пустого fallback; покрыто unit-тестом отказа `missing_artifact_reports_build_for_architecture` с mock `Runner`.

### Инфраструктура

- **CI: TMPDIR=$RUNNER_TEMP на шагах вместо /mnt/data/caches/tmp** (fix `ci.yml`, `nightly.yml`, `rust-release.yml`): тесты Rust застывали в `D-state` на `xlog_wait_on_iclog`, писа во временный каталог на XFS `/mnt/data`. Контекст `runner` недоступен в `jobs.<id>.env` (провал PR #339 run 52057551077 с PermissionDenied на /tmp), поэтому `TMPDIR: ${{ runner.temp }}` добавлен на уровне шагов (`env` шага) — там контекст `runner` доступен. Self-hosted раннер выставляет `TMPDIR=$RUNNER_TEMP` (`/opt/actions-runner/_work/_temp` на ext4). `mkdir -p "$CARGO_TARGET_DIR" "$TMPDIR"` оставлен в `rust-release.yml`.
- **Раннер: защита от блокировки ветки другим worktree** (fix `scripts/agent/runner.py`): `pick_branch` выбирает свободное имя (`task/<slug>` или `task/<slug>-r<ts>`), а после прогона claude в worktree-режиме ветка отцепляется (`git switch --detach origin/n2s`), чтобы другой слот мог удалить/пересоздать её без `fatal: a branch named ... already exists`.

### AWG-профиль

- **Doctor: цикл 60 с, только чтение** (пункт 1.7.1 change `rust-awg-selfheal`): `detect(all)` каждые 60 секунд пишет находки в лог панели, никогда не мутируя ФС; лечение только startup (auto && Blocking) или `POST /api/system/doctor/apply` с `confirm=true`.

- **Порядок движков и capability-проба** (пункт 2.2 change `rust-awg-selfheal`):
  `engine_order` хранится в `awg.json` (по умолчанию `firmware → awgtun`;
  `amneziawg-go` стартует только при явном `engine_order` — пункт 2.3.1), меняется через
  `POST /api/awg2/settings/engine-order` и виден в статусе; путь `firmware`/ядра
  применяет параметры AWG и читает их назад через `awg showconf`, кэширует пробу
  по платформе/версии/параметрам, а при `EINVAL`/`EOPNOTSUPP` выбирает следующий
  движок.
- **Doctor: adopt чужого `amneziawg-go`** (пункт 2.1 change `rust-awg-selfheal`): лечение `awg.engine.foreign_go` останавливает чужой процесс, удаляет его интерфейс и сокет и поднимает свой движок (через `confirm` в `POST /api/system/doctor/apply`).
- **UI doctor: карточка «Состояние» в разделе «Система»** (пункт 1.8 change `rust-awg-selfheal`): показывает находки `GET /api/system/doctor` с severity/outcome, кнопку «Исправить» только для `auto`-проверок, подтверждение перед лечением (`POST /api/system/doctor/apply`), состояния загрузки, пустого и ошибки. Ручные проверки отображаются без кнопки.

- **Doctor: ручные лечения с отчётом** (пункт 1.5 change `rust-awg-selfheal`):
  `awg.rules.orphan_route` удаляет осиротевшие fwmark-правила/таблицы;  `nfqws.go_hooks` переносит Go-хуки в `var/quarantine/`; `awg.address.foreign_owner`,
  `panel.duplicate`, `awg.active_id.dangling` выдают отчёт с рекомендацией. Без
  `confirm` лечение не выполняется (`manual`), с `confirm` — журнал в
  `var/doctor/journal.jsonl`.
- **Doctor: auto-лечения**: панель сама перезаписывает устаревший
  `nfqws-strategy-bypass.sh` из встроенного, переносит
  `awg-acceleration-state.json` чужой загрузки в `var/quarantine/` и удаляет
  временные файлы `.n2s-write-*` / `*.n2s-native.json` несуществующих
  интерфейсов; каждое лечение пишет запись в `var/doctor/journal.jsonl`.
- **Резервы активного профиля**: изменение `fallback_tunnel_ids` (без смены transport/standby) на роутированном профиле больше не отвергается с «изменение резервов затрагивает действующую конфигурацию AWG». `has_saved_edit` не блокирует чистую смену списка резервов, а только реальные transport/standby изменения. Включение standby на здоровом не-standby профиле больше не требует live demand — достаточно валидации графа. «Проверить соединение» на активном профиле не считает его интерфейс чужым.

- **Doctor: остановка таймера при выключении панели** (пункт 1.7.2 change `rust-awg-selfheal`): `doctor::startup` сохраняет `JoinHandle` 60-с read-only цикла в `AppState.doctor_timer`, добавлен `doctor::shutdown`, вызываемый из `awg_profiles::shutdown` — при перезапуске панели цикл детекта останавливается, утечка JoinHandle устранена. Тест `doctor_start_stop_cycle` покрывает цикл вкл/выкл.

### Инфраструктура

- **Обновление компактной панели**: демонтаж не передаёт маркер `N2S_DAEMONIZED`
  потомкам после fork, helper обновления не наследует его (иначе `detach()`
  возвращает `Ok(false)`, сервер зависает на переднем плане, а `install.sh` и
  helper не завершаются). stderr helper'а при неудаче попадает в `job.error`
  вместо общей фразы «Update helper exited with an error».
- **awgtun-cli в фиде** (пункт 2.3.2 change `rust-awg-selfheal`): отдельный пакет
  `nfqws2-strategy-awgtun` с бинарным файлом awgtun-cli (commit `738ce7e`, SHA256 и
  статическая ELF-проверка при сборке) под mipsel/arm/aarch64; базовый пакет панели
  заранее pinned на него. `deps.sh` считает `$AWG_DIR/awgtun-cli` установленным
  userspace AWG-движком.

- **Раннер агентов: гигиенические обороты про секреты не эскалируют задачу**: `HYGIENE_RE` вырезает «без секретов», «маскирование секретов», «отсутствие секретов», «утечка секретов»; раньше такие planning-задачи с `agent:queue` отклонялись как `escalate`.
- **`sync_entities`: выполненная задача сразу создаётся закрытой**: после `create` для `[x]` вызывается close; раньше issue оставался открытым до следующего sync.
- **`sync_entities`: длинный заголовок обрезается до 256 символов**: GitHub отклонял `issue create` с `Title is too long`; хвост заменяется на `…`.
- **`sync_entities`: закрытие issue без лишнего `gh issue edit`**: `update_issue` вызывает edit только когда есть поля для правки; иначе падал на `field to edit flag required`.
- **Раннер агентов: коммит агента — не «нет изменений»**: `has_agent_changes` учитывает и `git status`, и новый HEAD; раньше после коммита дерево было чистым и валидный прогон падал с `no_changes`.
- **sync_entities: атомарные подзадачи `N.M.K`**: `TASK_RE` принимает любую глубину нумерации; раньше текст подзадач прилипал к предыдущей задаче, а сами они не попадали в GitHub.
- **Bug-reporting 2.4: тесты санитизации, дедупа, лимитов**: `subsystem` в Worker и панели теперь редактируется (домены/IP/URL) до расчёта fingerprint и отправки в GitHub; тесты покрывают отказ секретов во всех полях, редакцию полей, дедуп (открытый/закрытый дубль, счётчик, fail-closed) и лимиты (per-IP/сутки, KV fail-closed, размер тела, очередь панели 20 FIFO).
- **Bug-reporting 2.1: Cloudflare Worker**: `scripts/agent/bug_report_worker/worker.js`
  принимает авто-репорты панели по allowlist полей (с согласием на свободный текст),
  отклоняет секретоподобное содержимое, вычищает URL/IP/домены, считает fingerprint
  в формуле `issue-triage`, дедуплицирует по `n2s-fingerprint` (комментарий/reopen),
  ограничивает 5/ч на IP (хеш с солью, без хранения IP) и 50/сутки в KV; PAT —
  только в secret. Тесты: `scripts/agent/tests/test_bug_report_worker.py`.
- **Bug-reporting 2.2: triage-расширение Worker**: приоритет метки выводится из
  severity (`blocker→P1`, `major→P2`, `minor→P3`); повторный репорт нумеруется в
  комментарии-счётчике (`Повторный авто-репорт #N`, счётчик в KV с TTL 180 дней)
  и повышает `severity:*`/`priority:*` существующей issue, не понижая их.
  Тесты: `scripts/agent/tests/test_bug_report_triage.py`.
- **Баги P0/P1 без epic не идут в `agent:queue`**: `queue_issue.py` и triage-шаг
  `epic_guard.py` ставят `needs:epic` и снимают `agent:queue` с `type:bug`
  `priority:P0|P1` без ссылки на epic/change — сначала change-план.
- **Bug-reporting 2.3: панель — настройка endpoint, consent, предпросмотр, офлайн-очередь**:
  `GET/POST /api/system/bug-report` (view/config/preview), `POST /api/system/bug-report/send`
  (allowlist, consent обязателен, санитизация секретов/URL/IP/доменов, очередь при сетевой ошибке),
  `POST /api/system/bug-report/flush` (повторная отправка по порядку). Frontend Card «Отчёты
  об ошибках» с формой, предпросмотром JSON и кнопкой «Отправить очередь».
- **Гигиена диска и git**: `autonomy.py prune` удаляет мёртвые worktree во всех корнях
  (`.claude/worktrees`, `worktrees/slot-*`, T3 worktrees), автоматически удаляет
  merged-ветки и устаревшие ветки после `archive/<branch>`-тега, крутит единый
  `CARGO_TARGET_DIR` с лимитом и чистит `caches/tmp`/`agent-accept` по TTL.
  `check.sh`/CI/release/nightly используют один target и guard свободного места;
  release-джоб убирает временный клон gh-pages через trap. Документ:
  `docs/storage-hygiene.md`, урок L-032, тесты `test_storage_hygiene.py`.

### Релизы

- **Каналы dev/stable и короткие версии `X.Y.Z`**: ветка = канал (`n2s` — dev-сборки в
  `gh-pages/dev/` без тегов, `main` — stable в `gh-pages/stable/` и алиас `root/`, тег
  `vX.Y.Z` и GitHub Release). Версия хранится в `VERSION` и инкрементится после dev-сборки.
  `scripts/agent/release.py` (роль `release-manager`) выпускает релиз, ведёт `CHANGELOG`
  и синхронизирует `main → n2s`. `install.sh`/`update.sh` принимают `N2S_CHANNEL=dev|stable`
  и мигрируют старый root-фид. Политика — `docs/release-policy.md`, контракт C22.

### Doctor

- **`POST /api/system/doctor/apply`** (пункт 1.3 change `rust-awg-selfheal`): лечение
  выбранных проверок или `"all"` по явному `confirm=true`. Без подтверждения или с
  неизвестным id — 400; при занятом `.store/lock` (второй экземпляр панели) — 409.
  Возвращает `HealReport`. Тесты: `doctor_apply_*`.### Процесс

- **Сущности процесса из спек**: `openspec/changes/<slug>` → epic, разделы
  `tasks.md` → story, пункты `- [ ] N.M` → task; синхронизация в GitHub
  (`scripts/agent/sync_entities.py`, workflow `entities.yml`) с managed-блоком,
  идемпотентностью и деградацией без scope `project` (эскалация
  `E-process-entities`). Таксономия `type/priority/severity/area` без новых
  FSM-состояний; находки аудита получают эти метки. `thread_id` в `outcomes.jsonl`,
  timeline в `$N2S_STATE`. Документы: `docs/process-model.md`, C23, ADR 0007.
- **Принципы принятия решений** — `PROJECT.md` §11 (искать готовое, SSOT,
  экспертиза, бесплатная инфраструктура), ссылка из `AGENTS.md`.
- **Change-планы**: `process-entities`, `bug-reporting` (клиентский авто-репорт
  без секретов, дедуп через существующий fingerprint).

### mihomo

- **Hooks mihomo (ip rule/nft)** (пункт 3.2 change `mihomo-rust`): `Plan::mihomo_hooks()`
  в `kernel/plan.rs` строит `ip rule` (pref 70, таблица 17841) и правила nft в отдельной
  таблице `inet n2s_mihomo` (mark/tproxy по режиму `Target::Mihomo`) без пересечения с
  таблицей AWG 17842 и политиками прошивки Keenetic; mihomo-зоны исключены из AWG
  `Object`-набора. Тесты: `mihomo_hooks_*`, `mihomo_zone_stays_out_of_awg_table_and_hooks`.
- **Target-правила mihomo в плане маршрутизации** (пункт 3.1 change `mihomo-rust`):
  `Target::Mihomo { mode: Tun | Tproxy | Fwmark(u32) }` в `kernel/plan.rs`;
  зона с одновременным AWG и mihomo target — явная ошибка валидации плана.
  Тесты: `mihomo_target_tests`.
- **Супервизор процесса mihomo** (пункт 2.3 change `mihomo-rust`): foreground-бинарь
  `mihomo-supervisor --data-dir <dir>` запускает `mihomo -f <data>/mihomo/config.yaml`,
  перезапускает с экспоненциальным backoff (1s → 2s → … ≤ 60s, сброс после 60s
  стабильной работы), пишет вывод в `<data>/mihomo/mihomo.log` с ротацией по размеру и
  маскированием URL подписок и секретных ключей, хранит состояние в
  `<data>/mihomo/receipt.json` (`pid`, `started_at`, `config_mtime`, `backoff_ms`,
  `restarts`, атомарная запись 0600) и восстанавливает его после перезагрузки.
  Тесты: `supervisor::tests::*`.
- **Генератор `config.yaml`** (пункт 2.1 change `mihomo-rust`): `MihomoState` → детерминированный YAML
  (`generate_yaml`: фиксированный порядок ключей `proxies`, `proxy-groups`, `rules`, `dns`, `tun`,
  списки в порядке вставки, экранирование строк) и запись `<data>/mihomo/config.yaml` с режимом 0600
  (`write_config`). Тесты: `deterministic_and_fixed_top_level_order`, `write_config_mode_0600` и др.
- **Валидация, атомарная замена и reload mihomo** (пункт 2.2 change `mihomo-rust`):
  `nfqws2_mihomo::apply_config` пишет `<data>/mihomo/config.yaml.tmp` (0600), проверяет
  `mihomo -t -f`, подменяет `config.yaml` (старая версия — `config.yaml.prev`) и вызывает
  `PUT /configs?force=true` через control API (`ControlClient::reload`). Отказ валидации
  оставляет старый файл и tmp удаляется; отказ reload возвращает `.prev` на место, делает
  best-effort reload старого конфига и возвращает ошибку. Текст ошибок фильтруется от
  секретов (`password`, `secret`, `uuid`, `token`, `private-key`, `authorization`).
  API панели — `POST /api/mihomo/apply` (тело `MihomoState`, controller из
  `<data>/mihomo/receipt.json`): 200 `{ok,path,prev}` либо 400/500 с `error`.
  Тесты: `deploy::tests::*`, `mihomo_apply_*`.
- **API `/api/mihomo/status`** (пункт 1.2 change `mihomo-rust`): статус mihomo в API панели
  — `running` (по receipt PID), `version` (бинарник или control API `/version`),
  `controller` (адрес control API из receipt), `error` (ошибки control API или отсутствие бинарника).
  Секреты не возвращаются.

### AWG/WARP

- **Вырезание /24-блоков пула WARP из зон и DNS-ответов**: для включённого
  WARP-профиля из CIDR-зон и DNS-ответов вырезаются целиком `/24`-блоки
  (`162.159.192.0/24`, `162.159.193.0/24`, `162.159.195.0/24`,
  `188.114.96.0/24`, `188.114.97.0/24`), а не только текущие адреса
  endpoint'ов. Ротация endpoint'а WARP между `apply` и `commit` больше не
  даёт «политика включает транспортный адрес VPN» и зависший `pending_commit`.
  Тесты: `warp_endpoint_block_carve_survives_endpoint_rotation_on_commit`,
  `subnet_carve_drops_inside_hosts_and_splits_ranges`,
  `answers_inside_transport_subnet_are_stripped`.

- **UAPI listen_port removed**: `uapi_message` no longer emits `listen_port` to match Go's `RenderUAPISetWithMark` behaviour (Go never sends ListenPort to UAPI). Config export still keeps ListenPort. Test: `uapi_message_never_emits_listen_port_even_when_config_has_it`.

- **WARP endpoint candidate parity with Go**: `warp_endpoint_candidates` now mirrors Go's `prioritizeWARPEndpoints` structure — non-2408 current endpoint first, then 11 bootstrap `:2408` seeds, then ping-ranked generated host×port combinations (all ports: 2408, 500, 1701, 4500, 8886 reachable within 16), then known WARP endpoints from other profiles, then current `:2408` last. Case-insensitive dedup, limit 16. ICMP ping scorer is injectable; tests use a stub. Test: `warp_endpoint_candidates_order_and_dedup`.

- **WARP endpoint /32 route pinning**: `probe_warp_endpoint` adds a `/32` (IPv6 `/128`) route via default gateway before UAPI probe using `ip route add` (not replace, to avoid overwriting foreign /32 routes; matching Go's `awgEndpointRouteCmd`). RAII guard cleans up on error/timeout; on successful handshake the pin is kept for tunnel lifetime (matching Go's behaviour in `warp_endpoint_linux.go`). Default route selection mirrors Go's `selectDefaultRoute`: skips `awg`/`wg`/`nwg` interfaces, handles `default dev <iface>` without `via`.

### AWG-профиль

- **Автозамена WARP endpoint при сбоях сервисов** (`warp-service-autorotate`):
  супервизор раз в 15 с проверяет через WARP HTTPS-доступность YouTube, Telegram,
  Discord и Instagram (TLS с SNI, временный `/32` в table 997, mark
  `0x60000000`). После двух провалов одной цели endpoint меняется живьём через
  UAPI с проверкой свежего handshake, сохранением в `awg.json`, обновлением
  fingerprint receipt и откатом при ошибке; только для WARP standard
  single-tunnel без `endpoint_backups`/`permanent`/`double_tunnel_id`.
  Тест: `warp_service_failures_trigger_endpoint_rotation_after_threshold`.
- Статус `engine` (`GET /api/awg2`, диагностика) отдаёт рядом с `native` выбранный движок
  (`engine`: `native-firmware` / `rust-userspace` / `kernel` / `none`) и `reason`; при
  `native-firmware` явно указано, что собственный движок не запущен. Существующие поля не
  изменены. Тесты: `engine_status_reports_native_firmware_without_own_engine`,
  `engine_status_reports_none_with_reason_when_nothing_available`,
  `awg2_status_exposes_engine_choice_and_reason`.
- Старт панели: перед подъёмом туннелей выполняется `doctor::detect` (находки пишутся в журнал
  `doctor`) и `doctor::heal_auto_blocking` — применяются только `auto`-проверки уровня
  `Blocking` (сейчас `awg.receipt.stray_active`). Ручные и `Warn`-проверки не трогаются.
  Тесты: `startup_logs_detect_and_heals_dirty_document`, `heal_auto_blocking` в `doctor`.
- Единый предикат пригодности нативного прошивки (`nfqws2-awg-profile::kernel::native_firmware_eligible`):
  `detected && obfs_module` — то же правило, что и в `select_engine` для `NativeFirmware`.
  `native_awg.usable` и `native_usable` теперь вычисляются через этот предикат (ранее требовали
  `wireguard` + загруженный/подходящий `amneziawg.ko`). Добавлен тест
  `native_usable_matches_engine_choice`, проверяющий согласованность по всем 4 комбинациям
  `detected/obfs_module`. `detect_native_available` в doctor.rs сообщает о vermagic mismatch
  отдельно, не влияя на `usable`.

### AWG: итоги изменения самолечения и отказа от Go (пункт 4.4.2 change `rust-awg-selfheal`)

- `docs/rust-native.md`: раздел «Отказ от Go-движка / миграция» зафиксировал, что `amneziawg-go`
  удалён из поставки и из кода панели; управление туннелями AWG доверено прошивке/ядру
  (`nwg*`/`kmod-amneziawg`) и `awgtun` (`engine_order = ["firmware", "awgtun"]`); `amneziawg-go`
  остался только как read-only детектор `awg.engine.foreign_go` в `GET /api/system/doctor`
  (лечение — `Manual`). Порядок и миграция с работы на Go описаны в том же разделе.
- `CHANGELOG.md`: отдельные пункты change `rust-awg-selfheal` (0.1–4.4.1) уже отражены
  в `[Unreleased]`; этот пункт закрывает change — задача 4.4.2 помечена в `tasks.md`.

## [2.0.0-ea-1+rust51]

### mihomo

- Новый Rust-крейт `nfqws2-mihomo` (пункт 1.1 change `mihomo-rust`): поиск
  бинарника `mihomo`, затем `mihomo-rs` (PATH и `/opt/sbin`, `/opt/bin`),
  разбор версии из `mihomo -v`, проверка процесса по `/proc/<pid>`, клиент
  control API `/version` (TCP и unix-socket) и явная ошибка `MihomoNotFound`.

### AWG и маршрутизация

- Выбор движка AmneziaWG (`nfqws2-awg-profile::runtime::select_engine`):
  приоритет — NativeFirmware (detected + xt_WGOBFS), затем RustUserspace
  (n2s-awg-engine artifact), затем KernelModule (kmod-amneziawg);
  `EngineChoice::None(reason)` с человекочитаемой причиной, если ничего
  недоступно. Тесты: `native_path_blocks_rust_engine`,
  `native_detected_without_obfs_does_not_pick_native`,
  `openwrt_without_kernel_picks_rust_engine`,
  `no_artifact_and_no_kernel_reports_none`.

- Единый проход `wg show` для списка и detail: кэш `DumpCache` (TTL 30с, ключ по
  root) в `nfqws2-awg-profile`; `live_interfaces` заполняет, `firmware_detail` и
  `snapshot` читают из кэша. Это устраняет повторные вызовы `wg show` при
  открытии карточки интерфейса.

### Панель

- Обновление компактной панели из UI больше не останавливает само себя:
  `POST /api/update` запускает отдельный helper `n2s update` (свой session id),
  который через `install.sh` останавливает сервис, ставит пакеты и поднимает
  панель заново. Удалён внутрипроцессный `orchestrate` с маркером
  `update-marker.json`, из-за которого обновление обрывалось на стадии
  `stopping` и панель оставалась остановленной.

- Адаптивный бюджет ресурсов (`rust/panel/src/resources.rs`): панель читает
  `MemTotal`/`MemAvailable`, число CPU и load average и выбирает потоки,
  паузы и размер очереди по железу; на 128 МБ — 1 поток, при load >
  1.5×CPU — 1 поток. BlockCheck берёт дефолт/потолок потоков из бюджета,
  явный `threads` клампится бюджетом и пишется в лог.

### Исправлено

- Doctor: `detect` покрывает все строки матрицы §1.1 (`awg.address.*`,
  `awg.engine.foreign_go`, `awg.rules.orphan_route`, `rules.helper.stale`,
  `accel.landmark.foreign_boot`, `nfqws.go_hooks`, `fs.temp_residue`,
  `panel.duplicate`, `awg.active_id.dangling`, `data.json.valid`); лечения
  новых проверок — `Outcome::Manual`, детект только читает.

- Обновление compact больше не оставляет сервис остановленным: ошибка после
  `stop_service` перезапускает сервис и пишет `stage=error` в маркер; маркер
  `stopping` на старте панели трактуется как прерванное обновление, старый
  `target_version` игнорируется, если он не новее текущей версии.
- AWG-клиент реконсилирует receipt при изменившемся профиле: принадлежащий
  панели процесс останавливается по receipt и перезапускается с новым
  профилем (`up`/`down` работают), чужой процесс даёт ошибку с pid и
  интерфейсом и не трогается.
- Нативный AWG-детект проверяет `wireguard`+`xt_WGOBFS` и `amneziawg.ko`
  (vermagic против ядра); при совпадении клиент загружает модуль через
  `insmod` и идёт нативным путём, иначе называет причину. В `deps.sh` —
  предупреждение о несовпадении vermagic.
- Doctor: `GET /api/system/doctor`, `GET /api/system/doctor/{id}` и секция
  `doctor` в `/api/diagnostics/report` (без секретов); проверки
  `awg.receipt.stray_active`, `awg.receipt.dangling_target`,
  `awg.engine.orphan_socket`, `awg.engine.native_available`,
  `awg.engine.module_outdated` (модуль собран под другое ядро, ручная
  пересборка `packaging/build-amneziawg-module.sh` под актуальный release).

### Тесты и CI

- Path-aware CI: `scripts/ci-scope.py` классифицирует изменённые пути, а jobs
  `test-host`/`mips` (`compact.yml`), `rust` и `frontend` (`ci.yml`)
  запускаются всегда и пропускают только нерелевантные шаги; job `test` —
  aggregator обязательного check-run'а; workflow/неизвестные пути и ошибки diff
  дают полный прогон (ADR 0005).
- PR-гейт `compact.yml` проверяет host и только `mipsel` (архитектура рабочего
  Keenetic); `openwrt`, `test-arm64`, `test-armv7`, `test-standalone` собираются
  только на теге `v*` или ручном `workflow_dispatch` (финальный релиз).
- `build-rust-compact.sh` принимает `scripts/rust-mips-cc.py` как soft-float
  MIPS CC; mipsel job делает `cargo fetch --locked` перед offline metadata.

## [2.0.0-ea-1+rust50] — 2026-12-21

### AWG и маршрутизация

- Диапазоны в зонах (например `geoip:cloudflare` — `188.114.96.0/20`) больше
  не захватывают transport-endpoint'ы резервных туннелей: адреса всех
  включённых endpoint'ов вырезаются из CIDR-диапазонов, а не только endpoint
  основного туннеля. Это устраняет ошибку «политика включает транспортный
  адрес VPN» и позволяет применить маршруты с резервными WARP-профилями.

### Тесты и CI

- Panel-тест `routing_http_off_noop_legacy_refusal_and_idle_shutdown` изолирован
  от хостового iptables через runner-шов в `dnsserver::Service`. Job `test`
  стабилизирован и включён в обязательные проверки автомержа на `n2s`
  (`rust frontend contracts test`): из `compact.yml` убраны legacy-Go шаги
  (`internal/app/automation.go:378` `sdfunc`, правка запрещена AGENTS §5),
  host-бинари для тестов собираются без LTO, продуктовые cross-сборки сохраняют
  release-профиль (ADR 0004).
- `compact.yml` берёт версию фида из последнего релиза `CHANGELOG.md`
  (устаревший `N2S_FEED_VERSION: 0.1.0-rust.6` валил сборку `test`/`mips`).
- В `CHANGELOG.md` возвращён раздел `## [Unreleased]` (его требует парсер),
  тест `merged_entries_cover_the_build_the_network_lags_behind` отвязан от числа
  релизов в changelog; panel-тесты снова проходят.
- Compact-тесты панели получают `N2S_MODULE_DIR` с собранными
  `nfqws2-strategies`/`nfqws2-runs`; тест периодического автоподбора проверяет
  локальный сбой воркера без привязки к тексту ошибки.

### Конвейер агентов

- Контракт непрерывности: planner/reviewer/chronicler автоматические,
  автоматический review-гейт `scripts/agent/review.py` (границы diff, evidence,
  `SELF_REVIEW:`, `check.sh --fast`), эскалации не блокируют пул, зависший
  `agent:wip` возвращается в очередь `reclaim_stale_wip`.
- `review.py`: служебные файлы (`agents/evidence/*`, `CHANGELOG.md`, память,
  эскалации) вне scope, fallback на `self_review` из evidence при обрезанном
  логе, чтение `allowed_paths` из `agents/tasks/<slug>.md`; `red_green.sh`
  декодирует хвосты логов с заменой битых UTF-8; `task_packet.py` без
  слова-триггера C17.

## [2.0.0-ea-1+rust49] — 2026-12-21

### AWG и маршрутизация

- `check_path` больше не считает занятым адрес туннеля на интерфейсе в
  состоянии DOWN без маршрутов: down-интерфейсы прошивки `nwg*` с теми же
  адресами не блокируют запуск собственных туннелей панели.
- Профиль с `client_iface=nwgN` переиспользует существующий kernel-интерфейс
  amneziawg с тем же ключом через `start_kernel` (без создания нового линка и
  без удаления `nwgN` при остановке и откате).

## [2.0.0-ea-1+rust48] — 2026-12-20

### Автоподбор стратегий

- Фоновый сканер категорий geosite: по очереди извлекает домены категории,
  создаёт/дополняет список без потери уже подтверждённых стратегий, запускает
  подбор и сохраняет победителя в сервис категории через общий редактор.
- Состояние сканера отдаётся в `/api/automation`; управление включается
  флагом `lists_scanner`.

### Прогоны

- Sandbox-правила firewall блокируются на время прогона и автоматически
  переприменяются при потере, вместо немедленного падения теста.
- Повтор прогона при потерянном правиле или занятом xtables-локе.

### AWG и маршрутизация

- Исправлены переключение подключений и автозапуск после перезапуска панели:
  устаревший флаг `routing.active` от Go на профиле вне целей Rust-маршрутов
  (Cloudflare WARP) больше не блокирует проверку `standalone()` для всего
  документа.
- Привязка профилей к firmware-туннелям `nwg*` и настройки клиентского движка.
- Восстановление полной политики при Recover после пропуска зоны без живого
  туннеля.
- Автоустановка недостающих зависимостей (`dnsmasq`, `nfqws2`) и восстановление
  bypass при старте панели.
- UI: единое сообщение состояния маршрутизации (ошибка, применение,
  переподключение, неприменённая ревизия) с рабочей кнопкой применения.

### Отказ от Go-движка

- **Удаление `amneziawg-go` из поставки** (пункт 2.4.1 change `rust-awg-selfheal`):
  `cleanup_go_hooks()` и её вызов выпилены из `packaging/install.sh`; сокеты и
  Go-хуки больше не управляются инсталлятором. Пользовательские туннели и данные
  не трогаются (бэкап и chroot-прогон — пункт 2.4.2).
- **Выпилены ветки запуска `amneziawg-go` из кода** (пункт 2.5.1 change `rust-awg-selfheal`):
  `awg-profile/src/client/linux/launcher.rs` больше не валидирует путь движка по путям
  Go (`/opt/usr/bin/amneziawg-go`, `/usr/bin/amneziawg-go`) — проверяется только имя
  интерфейса `awg*`; в `client/linux.rs` сообщение «требуются установленный amneziawg-go
  и /dev/net/tun» заменено на независимое от движка «требуется установленный
  userspace-движок AWG и /dev/net/tun». Read-only детектор foreign-движка
  (`awg.engine.foreign_go`) оставлен без изменений (пункт 2.5.2).

### DNS

- Перепривязка DNS-листенеров на мостах: старые сокеты закрываются перед
  повторным bind при EADDRINUSE и смене routed-состояния.

### Релиз и обновление

- GitHub Actions собирает compact-фид mipsel-3.4_kn, движок AWG и публикует
  ассеты релиза (пакеты, скрипты установки, `SHA256SUMS`) и фид в gh-pages
  (root, stable, dev); панель обновляется из стабильного фида.
- Установщик по умолчанию ставит Rust compact на Entware, сам настраивает
  opkg-фид и мигрирует старую Go-установку с сохранением данных.
- После успешного перехода удаляются Go-хвосты (старый бинарник, хуки AWG и
  `93-nfqws-dns.sh`), пользовательские файлы и `amneziawg-go` не затрагиваются.

### Диагностика и авторемонт

- `GET /api/diagnostics/report` и кнопка «Отчёт для issue» в логах: JSON с
  версией, платформой, настройками и очищенными от секретов логами.
- Issue Form с сигнатурой/подсистемой и workflow дедупликации
  `issue-triage.yml`: одинаковый fingerprint закрывает новую issue как дубликат
  исходной; без обязательных полей ставится `needs-info`.

## [2.0.0-ea-1+rust47] — 2026-12-16

### AWG

- Предупреждение о пропущенной зоне с недоступным туннелем сохраняется и для
  зон без learned/статических назначений (например, пустой Dev при лежащем awg1).
- Подтверждение применённых маршрутов (commit) устойчиво к фоновому истечению
  learned-маршрутов между apply и commit: изменившийся динамический набор не
  валит подтверждение, инвентаризация чужих объектов по-прежнему строгая.
- Ретрай iptables/ip6tables при занятом xtables-локе (exit 4) добавлен и для
  обычных команд, не только restore.

### DNS

- Перепривязка DNS-листенеров на мостах больше не падает с EADDRINUSE при
  смене routed/набора мостов: старый сокет закрывается перед повтором bind.

## [2.0.0-ea-1+rust46] — 2026-12-16

### AWG

- Применение маршрутов больше не падает из-за одного остановленного туннеля:
  зоны с недоступным туннелем пропускаются с предупреждением в состоянии
  маршрутизации, действующие зоны применяются; если живых зон не осталось,
  сохранённая ревизия не применяется и ошибка возвращается явно.
- Ретрай `iptables-restore`/`ip6tables-restore`/диагностических команд при
  занятом xtables-локе (exit status 4 или текст «Another app is currently
  holding the xtables lock») — временная блокировка не валит применение.

### UI

- Кнопка «Применить маршруты» и сохранение правил сразу блокируются и
  показывают «Применяем…», после ответа выводится тост и обновляется
  состояние; предупреждение маршрутизации отображается в карточке.

### Packaging

- Переустановка и обновление compact-пакетов больше не вызывают полное удаление
  сервиса: `prerm` может только остановить службу, а `postinst` восстанавливает
  init-скрипт, bypass helper/hook, зависимости и запуск панели.
- `nfqws2-strategy-compact` теперь зависит от всех модульных пакетов той же
  точной версии, поэтому прямой `opkg install`/`apk add` обновляет модули UI
  вместе с панелью.

## [2.0.0-ea-1+rust45] — 2026-12-15

### AWG

- Проверка firewall прежней панели больше не принимает правила прошивки
  Keenetic для нативных `nwg*`-туннелей и собственный DNS-redirect панели
  `n2s-dns-5354` за legacy-правила Go-панели.

## [2.0.0-ea-1+rust44] — 2026-12-15

### AWG

- WARP auto-probe выполняется на уже запущенном клиентском движке (паритет с
  Go): выбранный endpoint и рукопожатие сохраняются в том же демоне, без
  перезапуска второго движка.

## [2.0.0-ea-1+rust43] — 2026-12-15

### AWG

- Диагностика WARP auto-probe: при отсутствии handshake в ошибку пишутся
  результаты каждой пробы (UAPI reject / endpoint / handshake).

## [2.0.0-ea-1+rust42] — 2026-12-15

### AWG

- Паритет с Go для Cloudflare WARP: перед запуском клиента движок перебирает
  bootstrap/ingress endpoint'ы WARP (`188.114.97.100:2408`, `162.159.193.1:2408`
  и др.) через UAPI, ждёт свежий handshake, сохраняет выбранный endpoint в
  профиль и применяет его для bypass/маршрутов. При отсутствии handshake после
  всех проб следующая попытка перезапускает перебор.

## [2.0.0-ea-1+rust41] — 2026-12-15

### AWG

- Проверка цепочек mangle в bootstrap bypass использует `iptables -w` без
  аргумента ожидания: обёртка iptables на Keenetic отвергает `-w 2`.

## [2.0.0-ea-1+rust40] — 2026-12-15

### AWG

- Восстановление bypass при старте: если helper NFQUEUE Bypass отсутствует после
  переустановки панели, он создаётся автоматически вместе с hook'ом firewall и
  исключениями UDP-транспорта, без ручного «Применить списки».

## [2.0.0-ea-1+rust39] — 2026-12-15

### AWG

- Установка панели молча доустанавливает отсутствующие зависимости через
  `deps.sh`: DNS-сервер (`dnsmasq`/`dnsmasq-full`), `nfqws2-keenetic` с фидом и
  `amneziawg-go` из релиза с проверкой SHA256; ошибки не срывают установку.
- Исправлена привязка к чужому firmware-туннелю: если публичный ключ профиля не
  совпадает с peer'ом `nwg*`, профиль возвращается на свободный движок `awgN`
  вместо вечного отказа «peer с таким публичным ключом не найден в dump».

## [2.0.0-ea-1+rust37] — 2026-12-15

### AWG

- Preflight получил установку недостающих зависимостей: `POST /api/system/preflight/install`
  ставит только `dnsmasq` и `nfqws2` через `opkg`/`apk`, кнопка «Установить недостающее»
  в карточке проверки окружения.

## [2.0.0-ea-1+rust36] — 2026-12-15

### AWG

- Профиль автоматически привязывается к живому firmware-туннелю Keenetic по
  ключу сервера: дубли `awgN`/`nwgN` не создаются, один профиль виден в списке.
- При переносе `awg.json` на не-Keenetic сохранённая привязка `nwg*`
  возвращается к движку `awgN` без пересоздания подключения.
- Preflight проверяет DNS-сервер, `nfqws2` и движок AWG; движок выбирается
  по наличию: `kmod-amneziawg` (ядро), затем `amneziawg-go`. Rust-движка AWG в
  сборке нет.

## [2.0.0-ea-1+rust35] — 2026-12-15

### AWG

- Исправлен автозапуск legacy userspace-профилей AWG на Keenetic при активных
  маршрутах: восстановление поднимает движок и применяет маршруты без ручных
  действий.
- `awg show dump` вызывается только в kernel mode; userspace без UAPI-сокета —
  понятная ошибка о незапущенном интерфейсе вместо ошибки инструмента.
- Адаптивный текст ошибки маршрутов (`routing_state.error`) по платформе/
  источнику: на Keenetic — подсказка выбрать `nwg*`.
- Видимый выбор `nwg*`/«свой движок» в UI и применение маршрутов прямо из
  ошибки маршрутизации (apply+commit с сохранением `client_iface`).

## [2.0.0-ea-1+rust34] — 2026-12-15

### AWG

- Детект платформы (`keenetic`/`openwrt`/`unknown`): на OpenWrt источники — свои
  интерфейсы (`custom`, `awg*`), на Keenetic — интерфейсы прошивки (`nwg*`).
- Ядерный режим AWG (`/sys/module/amneziawg`): панель конфигурирует ядро через
  `ip`/`awg set`, свой демон не запускает; при `EINVAL`/`EOPNOTSUPP` — явный отказ
  вместо молчаливого перехода в userspace.
- Чтение состояния `awg*` без UAPI-сокета — из `awg show <iface> dump`; инструменты
  выбираются по семейству интерфейса, а не по наличию бинаря.
- API отдаёт `platform`/`iface_source`/`firmware_error`; «Параметры интерфейса»
  показывают `firmware_error` даже при пустом списке интерфейсов прошивки.
- Маршруты зон через интерфейс профиля; WAN-исключение по префиксу `awg`/`nwg`.

## [2.0.0-ea-1+rust33] — 2026-12-13

### DNS

- nat PREROUTING REDIRECT для LAN-перехвата DNS ставится ПЕРЕД _NDM_EZ_BYPASS,
  чтобы правила панели ловили запросы к 192.168.1.1:53 до ACCEPT-цепочки прошивки.
  Rust-панель сама устанавливает эти правила (комментарий n2s-dns-5354).
- Bridge handler перенаправляет локальные суффиксы (keenetic.net, lan, local,
  home.arpa, arpa, localdomain) в 127.0.0.1:53.
- Исправлен лимит 32 точных DNS-имён: префиксы geosite:/geoip:/list: больше не
  считаются точными именами.

## [2.0.0-ea-1+rust32] — 2026-12-13

### DNS

- Исправлен лимит 32 точных DNS-имён на политику: префиксы `geosite:`,
  `geoip:`, `list:` больше не считаются точными именами. Это позволяет
  использовать `geosite:instagram` и другие geosite-суффиксы без попадания
  в лимит 32 точных имён. social.json (32 домена) теперь работает.

## [2.0.0-ea-1+rust31] — 2026-12-12

### DNS

- Исправлен замкнутый круг rust30: инвентарь маршрутов считал правила
  панели `n2s-dns-5354` чужими («порт DNS на мосту LAN уже перенаправлен
  другим правилом»), apply падал и teardown снимал только что поставленные
  правила. Теперь инвентарь знает тег панели и не конкурирует с ним.

## [2.0.0-ea-1+rust30] — 2026-12-12

### DNS

- Панель сама ставит свои nat PREROUTING REDIRECT-правила на LAN-мостах
  (комментарий `n2s-dns-5354`, вставка первой строкой перед `_NDM_EZ_BYPASS`),
  идемпотентно переставляя их при каждом apply/reconcile; после перезагрузки
  роутера правила больше не пропадают. Пустой список мостов снимает правила.
- Локальные имена (суффиксы `lan`, `local`, `home.arpa`, `arpa`,
  `keenetic.net`, `keenetic.link`, `localdomain`) `Handler::Bridge`
  пересылает в резолвер прошивки 127.0.0.1:53: `my.keenetic.net` снова
  отдаёт адрес роутера из локальной зоны, а не публичный IP из движка.

## [2.0.0-ea-1+rust29] — 2026-12-12

### DNS

- Запросы домашней сети снова обслуживает движок панели: работают блокировка рекламы и шифрованные апстримы. LAN-ответ больше не ждёт установки маршрута — домены зон резолвятся без таймаута.

## [2.0.0-ea-1+rust28] — 2026-12-12

### Панель

- Окно «Что нового» называет установленную версию, а не ту, что записала в кэш прежняя сборка.

## [2.0.0-ea-1+rust27] — 2026-12-12

### DNS

- Отдача LAN-запросов из движка панели отключена: на роутере запрос домена из зоны маршрутизации ждал подтверждения маршрута и обрывался по таймауту, из-за чего клиенты теряли имена (claude.ai). Код перехвата готов, включение вернём после проверки этого пути.

## [2.0.0-ea-1+rust26] — 2026-12-12

### DNS

- Перехваченные с LAN сокеты пересоздаются, когда DNS-сервер панели запускается или останавливается: раньше уже открытые сокеты продолжали отвечать через резолвер прошивки, и блок-листы к домашней сети так и не применялись.

## [2.0.0-ea-1+rust25] — 2026-12-12

### DNS

- Запросы клиентов LAN, перенаправленные на панель, обслуживает движок DNS-сервера, а не резолвер прошивки: блок-листы, DoH-апстримы и выбор туннеля теперь реально применяются к домашней сети. Раньше перехват просто пересылал запрос в `127.0.0.1:53`, поэтому реклама не блокировалась и выученные адреса доменных зон не пополнялись клиентскими ответами.
- Журнал DNS-консоли по-прежнему живёт в памяти; строки запуска Telegram-прокси теперь пишутся в общий журнал панели с причиной отказа, включая попытку автозапуска при старте.

### Панель

- Список изменений дополняется версиями из самого сборки: кэш и GitHub Releases отстают, из-за чего на rust24 показывался последним rust20.

## [2.0.0-ea-1+rust24] — 2026-12-12

### Маршрутизация

- Правка списка резервов снова доступна на профилях с зонами: проверка требовала полного отсутствия выученных адресов и DNS-мостов, хотя зональный профиль несёт их всегда. Сверка установленного плана с подтверждённым больше не считает расхождением префиксы, которые пересчёт выбросил из-за недоступного семейства адресов.
- План, которым проверяется правка резервов, собирается с учётом выученных адресов и DNS-мостов — иначе живой профиль никогда не проходил проверку.
- Сообщение об отказе правки теперь говорит, что делать.

### Панель

- Кнопка «Применить маршруты» сразу подтверждает политику: раньше она запускала только 90-секундный пробный период, подтвердить который из интерфейса было нечем.
- Блок «Проверка окружения» больше не перезапрашивается на каждом опросе статуса, из-за чего страница дёргалась.


### Панель

- Дашборд показывает занятое и свободное место на разделе, где хранятся данные панели.
- Предупреждения и ошибки Telegram-прокси и SOCKS5 сохраняются в отдельном журнале размером до 128 КиБ. Обычные сообщения о соединениях и маршрутах прокси больше не записываются.


## [2.0.0-ea-1+rust23] — 2026-12-12

### Маршрутизация

- Режим `domain_source: "resolve"` больше не пустой: панель каждые 5 минут сама разрешает домены включённых туннельных зон своим резолвером и учит адреса тем же конвейером, что и клиентские DNS-ответы. Один пересбор маршрутов на весь проход, а не на каждое имя.
- Имена берутся из уже раскрытых источников зоны (`geosite:`, `list:`); маски, `geoip:` и DNS-proxy ссылки пропускаются.


## [2.0.0-ea-1+rust22] — 2026-12-12

### Маршрутизация

- Выученные из DNS адреса снова попадают в установленный план: основная сборка плана передавала пустой список сохранённых адресов, поэтому зоны только с доменными источниками (`geosite:`, `list:` без `geoip:`) не давали ни одного маршрута.
- Подтверждение политики больше не отбивается само от себя: `Commit` пересобирал план уже с выученными адресами и видел расхождение с только что установленным, из-за чего ревизия никогда не закреплялась и жила на 90-секундном пробном сроке.

### Панель

- Проверка обновлений работает на Entware: каталог `etc` теперь `/opt/etc`, а не прошивочный `/etc` только для чтения, из-за которого кнопка молча падала с `Read-only file system`.
- Пакет при установке создаёт ссылку `/opt/usr/bin/n2s`; без неё кнопка обновления отвечала «обновите через opkg» и не запускала самообновление.

## [2.0.0-ea-1+rust21] — 2026-12-11

### Панель

- Восстановление клиентов AWG больше не прерывается, когда сохранённой правке нужно ждать маршрут до WAN: проход доходит до остальных клиентов, а отложенный повторяется в следующем проходе. Раньше первый ожидающий клиент обрывал весь проход, и туннели оставались лежать.
- Кнопка обновления ставит новую версию сама: качает пакеты своего канала из личного фида, останавливает сервис, ставит компакт отдельно, модули по одному и запускает обратно; понижение версии запрещено, прерванная установка продолжается после перезапуска.
- Появился выбор канала обновлений: `stable` и `dev` (по умолчанию `stable`). Откат — переключить канал на stable и нажать «Обновить».
- «Что нового» и проверка обновлений смотрят релизы нашего репозитория, а не апстрима.

### Rust-сборка

- Весь workspace отформатирован: гейт `cargo fmt --check` в CI проходил только на пустом дереве.

## [2.0.0-ea-1+rust20] — 2026-12-11

### Rust-сборка

- Пересборка из проверенного дерева исходников: сборка rust19 была сделана, пока в рабочем дереве шли правки соседнего агента. Шаблонные сообщения «неверный или слишком большой набор статических маршрутов» заменены точными: имя интерфейса, длина ключа, MTU, идентификатор или неиспользуемый туннель.

## [2.0.0-ea-1+rust19] — 2026-12-11

### Rust-сборка

- Проверка плана больше не отвергает его из-за строк резервов и назначений, у которых нет маршрута: такая строка ничего не применяет, а появляется она, когда зона теряет адрес (вырезан транспорт туннеля, семейство не поддержано) или когда снимок записан прежней сборкой. Проверяются только реально маршрутизируемые строки.
- В свежем плане такие строки по-прежнему отбрасываются, а сохранённый журнал очищается при загрузке.

## [2.0.0-ea-1+rust18] — 2026-12-11

### Rust-сборка

- Строки резервов и назначений без маршрута отбрасываются и при сборке плана, и при загрузке сохранённого журнала: зона может потерять адрес (вырезан транспорт туннеля, семейство не поддержано), а снимок старой сборки может ссылаться на селекторы, которых больше нет. Такой строкой нельзя управлять, поэтому из-за неё больше не отвергается весь план.
- Диагностика «резервов больше, чем маршрутов» перечисляет до трёх лишних селекторов.

## [2.0.0-ea-1+rust17] — 2026-12-11

### Rust-сборка

- Проверка плана считает уникальные селекторы резервов и назначений: снимок, записанный старой сборкой с повторами, больше не отвергается как «резервов больше, чем маршрутов».

## [2.0.0-ea-1+rust16] — 2026-12-11

### Rust-сборка

- Дубли селекторов в резервах и назначениях схлопываются, поэтому проверка «резервов больше, чем маршрутов» больше не срабатывает на политике с пересекающимися зонами. Отказ теперь указывал бы настоящую причину, а не счётчик.

## [2.0.0-ea-1+rust15] — 2026-12-11

### Rust-сборка

- Каждый отказ проверки плана теперь называет свою причину и виновника (префикс, туннель, селектор) — вместо одного текста «неверный или слишком большой набор статических маршрутов AWG».

## [2.0.0-ea-1+rust14] — 2026-12-11

### Rust-сборка

- Отказ «неверный или слишком большой набор статических маршрутов AWG» заменён точными причинами: смешение общих и привязанных к источнику маршрутов или превышение предела с указанием фактического числа.

## [2.0.0-ea-1+rust13] — 2026-12-11

### Rust-сборка

- Правило с источником-устройством и назначением «весь трафик» больше не считается опасным: оно не захватывает трафик самого роутера, поэтому применение маршрутов проходит. Ошибки проверки плана теперь называют конкретную причину и префикс вместо общей фразы про «слишком большой набор».

## [2.0.0-ea-1+rust12] — 2026-12-11

### Rust-сборка

- Уточнено исключение транспорта: диапазоны (geoip) разрезаются вокруг адреса endpoint, а адрес вида «весь трафик» от устройства не режется и не блокирует применение — трафик самого роутера к endpoint не попадает в правило устройства. Диагностика отказа маршрутов теперь называет адрес, интерфейс и префикс.

## [2.0.0-ea-1+rust11] — 2026-12-11

### Rust-сборка

- Транспортный адрес туннеля исключается из назначений зоны, даже если он вписан в `ips` или в список доменов руками: трафик к нему ушёл бы в тот же туннель и зациклился. Раньше такая зона блокировала применение всех маршрутов ошибкой «политика включает транспортный адрес VPN». Ошибка остаётся только если у зоны нет больше ни одного назначения — тогда в тексте указано её имя.

## [2.0.0-ea-1+rust10] — 2026-12-11

### Rust-сборка

- «Применить маршруты» больше не падает на ошибке «политика включает транспортный адрес VPN»: если DNS-ответ домена зоны совпадает с транспортом её же туннеля (например, домены Cloudflare и адрес WARP), этот адрес исключается из назначений зоны. Явный IP из поля `ips`, совпадающий с транспортом, по-прежнему даёт понятную ошибку с именем зоны и туннеля.
- «История изменений» по клику на версию берётся из GitHub Releases (кэш 6 часов, при недоступности GitHub — кэш, затем текст из сборки); отдельно показывается, откуда взяты данные.

## [2.0.0-ea-1+rust9] — 2026-12-11

### Rust-сборка

- Перестановка правил маршрутизации больше не применяется на каждое нажатие ▲/▼: порядок меняется в черновике мгновенно, на сервер уходит один запрос по кнопке «Сохранить и применять». Раньше каждое движение запускало резолв доменов (до 8 с) и пересборку nft/ipset.
- Раздел DNS: необязательная защита порта DNS-сервера цепочкой `N2S_DNS_IN` — LAN-подсеть, адрес роутера и интерфейс определяются при запуске, при неудачном определении правило не ставится. По умолчанию выключено; номер очереди берётся из конфигурации панели.
- Дезинхронизация DNS-over-TCP (цепочки `N2S_DNS_PRE/POST` и метка `SO_MARK`) пока не включена: правила генерируются, но сокеты не помечаются, поэтому Go-хук снимать рано.

## [2.0.0-ea-1+rust8] — 2026-12-10

### Rust-сборка

- Клик по номеру версии открывает «Историю изменений»: панель отдаёт `CHANGELOG.md` через `GET /api/changelog`, текущая версия помечена значком.
- `list:ИМЯ` в маршрутизации сначала ищет список панели (по id, затем по имени без учёта регистра и пробелов), а файл `ИМЯ.list` в каталоге NFQWS2 остаётся запасным вариантом; ошибка теперь называет оба места.
- Второй источник геосписков — itdoginfo/allow-domains: свой URL и переключатель, файл хранится как `geosite-itdog.dat` с типом geosite (категория `russia-inside`). Сбой второго источника не трогает основной geosite.
- Раздел AWG показывает, что прошивка умеет native-обфускацию (`wireguard asc` + `xt_WGOBFS`), и что панель пока поднимает туннели через встроенный amneziawg-go.
- «Проверка окружения»: tun, iptables, ip6tables, ipset, ndmc и движок AWG — с кнопкой установки вместо голого текста ошибки.
- Зависшее «Готовность маршрутов пока не подтверждена» долечивается само: панель сравнивает сохранённую и применённую ревизии, догоняет отставшую (Apply+Commit, не чаще раза в 5 минут) и показывает «сохранённая N / на роутере M» с кнопкой «Применить маршруты».

## [2.0.0-ea-1+rust7] — 2026-12-10

### Rust-сборка

- Сборка для Keenetic (mipsel) больше не собирается hard-float: скрипт требует soft-float тулчейн musl.cc (`mipsel-linux-muslsf-cross`) и падает с понятным сообщением, если подставлен hard-float. Артефакт проверен: `n2s-compact 2.0.0-ea-1+rust7` запускается под qemu-mipsel.
- Перезапуск NFQWS2 не падает из-за чужих правил NFQUEUE: остатком считаются только цепочки движка (`nfqws_pre/post/bypass`) или правила без `--queue-bypass`; Go-хук DNS больше не мешает.
- `POST /api/services/restart` отвечает 400 на пустой список и неизвестный сервис вместо тихого «успеха».
- IPv6-адрес зоны на IPv4-only туннеле больше не валит применение: селектор отбрасывается (или закрывается killswitch в защищённом плане), а мёртвый пир по-прежнему даёт ошибку.
- Вызовы `iptables -w N` ретраятся как `-w` → без флага: прошивка 1.4.21 отвергает числовой аргумент, из-за чего BlockCheck и прогоны падали.
- DNS-сервер панели показывает маршрут `NFQWS` со статистикой по запросам, как в Go-версии.

## [v1.9.1] — 2026-11-21

### AmneziaWG

- **Четыре режима двойного туннеля.** «Постоянный» всегда использует внешний WARP или AWG. «Резервный» пробует двойной туннель первым после сбоя прямого подключения. «Последний шанс» сохраняет прежний порядок с проверкой всех обычных резервов. «Автоматически» после быстрого перехода на двойной туннель проверяет обычные резервы и переводит трафик на подтверждённый резерв с одним туннелем.
- При продолжающемся исходящем трафике watchdog раньше проверяет, отвечает ли туннель. Сбой подтверждается двумя короткими пробами через этот же туннель и счётчиками приёма. Это сокращает ожидание, когда интерфейс остаётся поднятым и у него ещё есть недавний handshake.
- Логика проверки связи отделена от запуска туннелей и применения маршрутов. Опрос состояния и выбор резервов используют краткие данные профиля вместо копирования ключей, пиров и списков правил.

### DNS OpenWrt

- Панель находит прежний анонимный экземпляр `dnsmasq` после перестановки секций UCI. При неоднозначном совпадении автоматическая запись остаётся заблокированной. Для старого сохранённого состояния панель предлагает подтвердить единственный экземпляр с совпадающими настройками, если доступна безопасная привязка.

## [v1.9.0] — 2026-11-19

### Двойное туннелирование AmneziaWG

**Добавлена система двойного туннелирования.** После исчерпания резервных IP и обычных VPN-подключений Keenetic может переподключить основной AWG через выбранный WARP или другой AWG. Настройка находится в разделе **«AmneziaWG → Резервные подключения → Двойной туннель»**.

**Пример работы.** Роскомнадзор через ТСПУ блокирует прямой доступ к IP вашего AWG-сервера. Если рабочий WARP или другой AWG по-прежнему доставляет UDP до этого сервера, можно продолжить пользоваться своим сервером без покупки нового VPS или IP-адреса. Сайты и приложения, которые проверяют ваш IP, по-прежнему видят привычный выходной адрес основного AWG. При блокировке этого адреса самим приложением ограничение на его стороне сохранится.

`Keenetic → WARP или другой AWG → ваш основной AWG → интернет`

### Остальные изменения

- Панель показывает внешний туннель, подтверждённый выходной IP и ошибки. Готовность проверяется по свежему handshake основного AWG и HTTPS-запросу через него. Если обычный резерв восстановился, он снова получает приоритет.
- Роутер направляет UDP-транспорт основного AWG по отдельному маршруту, учитывает MTU обоих туннелей и блокирует прямой выход помеченных пакетов при потере внешнего пути. Используются существующие пиры и ключи.
- При удалении или замене VPN-профиля панель учитывает ссылки на него как на внешний туннель. Циклические зависимости отклоняются при сохранении.

[Условия работы и настройка двойного туннеля](https://github.com/Omn1z/nfqws2-keenetic-strategy-selector/blob/v1.9.0/docs/awg-over-warp.md)

## [v1.8.7] — 2026-11-18

Защита настроек Amnezia и DNS от прерванной записи и случайной перезаписи после перезапуска.

- Запись хранилища использует уникальные временные файлы, синхронизацию данных и каталога, а для Amnezia, DNS Server и списка DNS — до двух резервных поколений с контрольными суммами. Повреждённые и отсутствующие конфиги восстанавливаются из проверенной копии; исходные повреждённые байты сохраняются отдельно.
- Ошибка чтения или повреждение конфигурации больше не запускают перезапись начальными настройками и генерацию новых ключей Amnezia. При отсутствии исправной копии обычные изменения блокируются с пояснением; восстановление архива, явный импорт DNS Server или сброс списка DNS выполняются отдельно.
- Ошибки сохранения Amnezia и списка DNS возвращаются вызывающему коду; неудачная запись не выдаётся за сохранённое изменение. Межпроцессная блокировка и проверка исходной версии защищают конфиги от второго процесса и устаревшего состояния в памяти.
- DNS обновляет чистую форму при опросе и проверяет версию настроек при сохранении. Устаревшая вкладка получает конфликт вместо перезаписи новых правил и провайдеров.
- Восстановление архива проверяет все записи до применения, использует синхронизированные атомарные замены и перезагружает менеджеры Amnezia/DNS под блокировками. Служебные копии и блокировки хранилища исключены из архивов; права закрытых конфигов сохраняются.
- Для ещё не исправленного upstream advisory `GHSA-fc5q-39xc-vjpf` задано временное исключение до 25 ноября 2026 года только в зависимостях сборки. Аудит runtime-зависимостей и остальных advisory остаётся обязательным; сборка отдельно запрещает попадание `picomatch` в код панели. Условия и проверка исключения описаны в `SECURITY.md`.

## [v1.8.6] — 2026-11-17

Резервные IP одного VPN-сервера и восстановление установки при неработающем HTTPS-клиенте.

- Для одного AWG/WireGuard-подключения можно сохранить до восьми резервных IPv4/IPv6 того же сервера с общими ключами. При сбое параллельный ping помогает выбрать следующий адрес, а работоспособность подтверждается VPN-handshake или входящими данными. Рабочий резерв сохраняется до следующего сбоя; отдельные резервные подключения включаются после проверки всего IP-пула. Основной endpoint и экспорт не меняются; адреса транспорта исключены из туннельной маршрутизации и NFQUEUE по UDP-порту.
- Исправлена установка на Entware с неработающим `curl`: загрузчик проверяет запуск HTTPS-клиентов, сохраняет исправный GNU wget и при необходимости устанавливает `coreutils-timeout` с проверкой его работы. Загрузки ограничены по времени и разрешают только HTTPS-переадресации; проверка сертификатов и SHA-256 сохранена ([issue #17](https://github.com/Omn1z/nfqws2-keenetic-strategy-selector/issues/17)).

## [v1.8.5] — 2026-11-16

Снижены накладные расходы маршрутизации AWG; улучшены работа с памятью, восстановление DNS и загрузка обновлений.

- Панель и движок собираются Go 1.26.11 с исправлением [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859) / CVE-2026-97054 в HTTP-сервере. Для новых VPS-развёртываний обновлены закреплённые архивы Go и их SHA-256.
- Проверка обновлений панели использует официальное зеркало GitHub Pages, если GitHub API временно недоступен или возвращает 403/429. Версия и SHA-256 берутся из проверенного описания зеркала без выполнения установочного скрипта; резервная загрузка закреплена на конкретном релизе и проверяется перед заменой бинарника.
- Для проверенного Keenetic Giga KN-1012 добавлен явно включаемый режим ускорения прямого трафика при работающей Amnezia. VPN-интерфейсы исключаются из PPE, первые пакеты соединений остаются доступны NFQWS. Кеш аппаратных потоков очищается без перезагрузки модуля при обучении DNS и восстановлении маршрутов. Исходное состояние сохраняется для точного восстановления, включая ожидание загрузки аппаратного модуля. Неподдерживаемые правила NFQUEUE и ошибки проверки оставляют ускорение выключенным.
- Режим ускорения включается переменной `N2S_AWG_SELECTIVE_ACCEL=1` и ограничен проверенной моделью KN-1012/MT7981; по умолчанию выключен. [Инструкция включения](https://github.com/Omn1z/nfqws2-keenetic-strategy-selector/blob/v1.8.5/README.md#ускорение-прямого-трафика).
- Правила AWG проверяют совпавший IP-набор один раз, затем выполняют маркировку и завершение обработки в отдельной цепочке подключения. Сохраняются порядок правил, исключения и маски меток; устаревшие цепочки удаляются атомарно.
- Профиль памяти новых процессов Amnezia учитывает память роутера и число подключений. Обновлённый движок использует меньшие очереди пакетов и UDP batch; панель распознаёт эту сборку и предлагает отдельное обновление движка. Работающие туннели сохраняются при перезапуске панели.
- Временная ошибка чтения статуса работающего VPN-процесса получает ограниченное время на повторную проверку. Подтверждённый входящий трафик учитывается при определении здоровья подключения, даже если timestamp handshake не обновился.
- DNS может восстановить собственный пустой, заполненный нулями или узнаваемо обрезанный netfilter hook после повреждения записи. Повреждённый файл сохраняется вне каталога автозапуска; чужие скрипты и символические ссылки не заменяются. Новая запись синхронизируется перед атомарной заменой.
- Исправлена передача нескольких параметров в BusyBox `sysctl`: ключ `-w` указывается один раз перед присваиваниями.

## [v1.8.4] — 2026-10-28

При удалении VPN-подключения можно сразу перенести связанные правила и списки на другой AWG/WARP-профиль.

- Окно удаления предлагает выбрать замену либо оставить правила в ожидании ручного назначения. Учитываются также выключенные и ожидающие правила; сохраняются домены, IP/CIDR, ссылки на списки, фильтры устройств, действие и приоритет.
- При переносе обновляются резервные ссылки правил и общие списки резервов подключений. Удаляются повторы и самоссылки; циклическая схема отклоняется до удаления сервера.
- Выбор подключения сохраняется при обновлении статуса. Если выбранный сервер исчез, удаление блокируется; выключенный или ещё не настроенный профиль не включается автоматически.
- Перенос сначала сохраняется на диск; при отказе записи выполняется восстановление исходного состояния. Неподтверждённое сохранение и ошибки применения маршрутов отображаются отдельно; выполненное удаление с предупреждением не предлагается повторять.

## [v1.8.3] — 2026-10-27

Обновлена компоновка дашборда, улучшено выделение текста, ускорено восстановление AmneziaWG и добавлены резервные подключения на уровне VPN-профиля.

- Дашборд объединяет WAN и VPN в общую таблицу, основные показатели — в компактную верхнюю полосу, а статистику DNS — в три смысловые карточки. Сохранены текущие метрики, управление сервисами, ресурсы роутера, процессы и устройства; таблицы доступны и на узких экранах.
- Экраны прогонов, соединений, устройств, BlockCheck и стратегий получили такую же компоновку: общая сводка, отдельные панели настроек и фильтров, компактные таблицы результатов. Сохранены операции подбора и диагностики, редакторы, импорт и экспорт; поиск и фильтры используют реальные данные панели.
- В единой компоновке обновлены MTProto, блобы, DNS-профили, GeoSite/GeoIP и списки: настройки сгруппированы по назначению, каталоги отделены от редакторов и загрузки. Сохранены резервный маршрут Telegram, генерация и захват блобов, корзина, обновление Geo-баз и рабочие стратегии списков. Ссылка подключения и секрет MTProto скрыты до явного показа.
- Выделение текста получило контрастный синий фон в обеих темах по всей панели, включая поля ввода, логи и кодовые редакторы. В CodeMirror исправлено перекрытие выделения фоном активной строки (issue #15).
- Добавлена общая вкладка AWG с настройками автопопыток. По умолчанию первая минута отказа проходит без дополнительной паузы, затем используется пауза 5 секунд, а через час непрерывного отказа — 90 секунд. Начало длительных пауз настраивается от 30 до 60 минут. Отсчёт ведётся по длительности отказа, сохраняется при создании интерфейса и сбрасывается только после подтверждённого восстановления связи.
- Интервал supervisor сокращён до 3 секунд, ожидание handshake по умолчанию составляет 20 секунд. Настроенная пауза начинается после проверки handshake; сохранение общих настроек пересчитывает ожидающие попытки без перезапуска исправных туннелей.
- Для основного подключения можно сохранить упорядоченный список резервных VPN-профилей, общий для всех его правил. Режим ожидания держит резервы offline до сбоя; при отказе запускается следующий, после восстановления основного ненужные резервы останавливаются. Общий резерв остаётся запущенным, пока нужен хотя бы одному основному подключению.
- Переключение сохраняет списки маршрутизации и выбранный профиль редактора; DNS и прокси с явно выбранным основным подключением используют его рабочий резерв. Проверяются отсутствующие подключения, самоссылки и циклы.
- Трассировка потоков учитывает выбранный резерв и показывает физический интерфейс отправки. Маршруты Telegram-прокси обновляются и при смене уже работающего резерва. В интерфейсе пояснено различие резервов отдельного правила и общего списка подключения.
- В интерфейсе доступны множественный выбор резервов, изменение приоритета и проверка основного/резервных соединений. Результат отдельно подтверждает handshake и HTTPS через выбранный интерфейс, показывает внешний IP; временный резерв останавливается и при отмене теста.
- Подготовлен проект AWG через WARP с отдельной маркировкой транспортного сокета, ограничениями MTU и сценариями проверки. Автоматический вложенный туннель пока не реализован; обычный WARP-резерв использует выход Cloudflare.

## [v1.8.2] — 2026-10-25

Shadow DNS получает DNS провайдера на PPPoE-подключениях Keenetic при включённом «Игнорировать DNS провайдера».

- Добавлено чтение адресов DNS из сообщений `pppd` о текущем IPCP-сеансе. Проверяются настроенный WAN `pppN`, основной маршрут, IPv4, номер сеанса и его время начала; состояние PPPoE сверяется до и после чтения журнала.
- Записи старого или завершённого сеанса и отдельные сообщения `name server … is ignored` без привязки к PPP не используются. PPPoE-адреса не сохраняются как DHCP-аренда.
- Для PPP WAN кнопка «Получить DNS сейчас» повторно проверяет доступные сведения и объясняет, почему обновление DHCP неприменимо. Убрано ошибочное сообщение о возможном обновлении аренды при отказе до отправки команды.
- Если начало текущего PPPoE-сеанса уже исчезло из журнала или прошивка не выдаёт нужные сведения, определение DNS остаётся недоступным. После ручного переподключения PPPoE можно повторить проверку; автоматически сервис WAN не переподключает.
- Добавлены проверки смены и повторного использования сеансов, обновления без DNS, вложенных полей Keenetic, фильтрации адресов, диагностических данных и сообщения об отказе DHCP.

## [v1.8.1] — 2026-10-24

Исправлено неограниченное накопление записей диагностических кэшей AmneziaWG при длительной работе панели.

- Кэш соответствий IP и доменов и кэш неудачных PTR-запросов ограничены 4096 записями каждый. При переполнении удаляются самые давно обновлённые записи.
- Просроченные записи очищаются при последующих обращениях к кэшу, даже если исходный IP больше не встречается. Наблюдение доменов сохраняется при выключенной записи трассировки; прежние сроки повторных PTR-запросов сохранены.
- Добавлены регрессионные тесты ограничения размера, очистки просроченных записей, разных TTL и конкурентного доступа. Проверка конкурентного доступа включена в релизный CI с детектором гонок.
- Сборки панели и AWG переведены на Go 1.26.10 с исправлением проверки недоверенных промежуточных сертификатов в `crypto/x509` (GO-2026-6809). Обновлены закреплённые контрольные суммы компилятора для установки AWG на VPS и проверка безопасности установленного движка. Обязательная проверка уязвимостей сохранена.
- Зависимость сборки интерфейса Vite обновлена до 7.3.7 с исправлениями безопасности; проверка `npm audit` сохранена.

## [v1.8.0] — 2026-10-15

Сервисные стратегии NFQWS2, наблюдение DNS-маршрутов AmneziaWG и обновление TG WS Proxy.

### NFQWS2

- Добавлена вкладка «NFQWS2 → Сервисы»: именованные сервисы, группы доменных зон и IPv4/IPv6-сетей с отдельными стратегиями. Каждый `--new`-профиль получает список целей и применяется перед глобальными профилями; выключенный сервис возвращается к глобальной стратегии.
- TCP/UDP-порты определяются из фильтров и объединяются с глобальными портами. Пересечения зон и предел `multiport` проверяются до сохранения. Предпросмотр показывает итоговые параметры; HTTPS-проверка доменов использует текущую работающую конфигурацию роутера.
- Сохранение сервисов защищено ревизией и откатом файлов при ошибке. Списки с хешем содержимого сохраняют цели работающей стратегии до полного перезапуска. Редактор конфига сохраняет управляемый блок; глобальные порты пересчитываются перед запуском, устаревший `.run` удаляется, запуск проверяется по процессу движка.
- Архивы и снимки стратегий включают настройки сервисов, восстанавливают их вместе с конфигом и пересоздают пути к управляемым спискам сервисов для целевого роутера. Старые глобальные архивы очищают более новые сервисные настройки с предупреждением; работающие управляемые списки сохраняются до перезапуска.
- В NFQWS2 и на дашборде добавлен переключатель службы. Ручное выключение сохраняется после перезапуска панели и роутера, имеет приоритет над watchdog и фоновым авто-подбором. Reload убран; «Перезапуск службы» применяет сохранённый конфиг, стратегии, Lua-скрипты и списки. Остановленную службу сначала нужно включить переключателем.

### AmneziaWG

- У каждого правила появился список «Обнаруженные маршруты» только для чтения: дополнительные имена, IP-адреса, источники LAN и время обнаружения. История хранится отдельно от исходных списков и трассировки, переживает переименование и перестановку правил; старые записи после перезапуска не выдаются за подтверждённое состояние ядра.
- Режим обработки доменов явно назван «DNS Routing». Маршруты устанавливаются синхронно до отправки DNS-ответа устройству; учитываются и ответы встроенного DNS Server, включая его DoH. Сторонний DoH/DoT на устройстве остаётся вне наблюдения роутера. Маршрутизация через несколько подключений пока использует IPv4; для подходящих туннельных правил AAAA подавляется.
- При применении правил до 128 ранее замеченных имён используются для предварительной подготовки с повторной проверкой правил и приоритетов. История ограничена 4096 наблюдениями; новые DNS-ответы обрабатываются независимо от лимита подготовки. Чтение истории не запускает DNS-запросы и не меняет пользовательские списки.
- Восстановление резервной копии синхронизирует историю с памятью: отложенное сохранение и остановка панели не перезаписывают восстановленные наблюдения старыми данными. Ошибка восстановления сохраняет прежнюю историю.

### Telegram

- TG WS Proxy синхронизирован с Flowseal v1.11.2 (`307a384ab7f522e34bb1a045884d0bd90f40bee5`): восстановление HTTP/2 после тайм-аутов, пополнение бюджета повторов по новым ответам и поддержка padding до 256 байт у незашифрованных MTProto-сообщений.
- Остановка дожидается завершения фоновых подключений CF Worker и закрывает поздние результаты отменённых подключений. HTTP-префикс `OPTI` исключён из relay-handshake. Сохранены проверка TLS, настройки прокси и адаптации для роутера.

### Автоматизация

- Авто-пик стратегии управляется переключателем во вкладке «Автоматизация» и выключен по умолчанию. Состояние сохраняется после перезапуска; фоновые запуски, включая расписание, требуют включённого переключателя. Выключение во время фонового сканирования запрещает применение его результата.
- Расписание использует общий компонент Switch и недоступно при выключенном авто-пике. «Пик сейчас», ручные тесты и ручное применение остаются отдельными действиями. Ошибка сохранения настроек возвращается в интерфейс без изменения текущего состояния.

## [v1.7.51] — 2026-10-11

Исправлен NFQUEUE bypass при сохранённом рабочем конфиге с несколькими WAN-интерфейсами.

- Исправлен повторный отказ NFQUEUE bypass на нескольких WAN-интерфейсах после обновления: штатный NFQWS2 загружает `nfqws2.conf.run` после основного конфига и мог возвращать старый список `eth4,eth3,eth2.4`. Теперь нормализуются оба существующих файла, включая восстановление bypass со свежим DNS-кешем.
- Рабочий снимок сохраняет свои интерфейсы, порты, политику, номер очереди, права и владельца; новые настройки из основного конфига не переносятся в него. Отсутствующий `.run` не создаётся, оба файла проверяются до записи.
- Добавлены регрессионные тесты загрузки `.conf` → `.conf.run`, применения IPv4/IPv6, восстановления при изменении только рабочего снимка и сохранения остальных параметров.
- Устранена нестабильность теста отключённого DNS-планировщика: параллельные DNS-запросы проверяются независимо от количества TCP-соединений, которые HTTP/2 может переиспользовать. Рабочая логика DNS не изменена.

## [v1.7.50] — 2026-10-11

Исправлены TCP-стратегии, способные ломать TLS, и изоляция автоподбора NFQWS2.

- Встроенный `auto-fake-msft-md` отправлял поддельный ClientHello без защиты от приёма настоящим сервером. На Keenetic это воспроизводилось как `ERR_SSL_PROTOCOL_ERROR` / `bad record mac` у GitHub Avatars. У TCP-фейков каталога теперь есть отдельные параметры отбрасывания; изменение `tls_mod`, перекрытие `seqovl` и перестановка `tcp_ts_up` не считаются такой защитой.
- Удалены кандидаты, повреждавшие реальные сегменты через `tcp_md5` или `badsum`; параметры фейковых частей отделены от настоящего TLS-потока. Сдвиги sequence для фейков направлены назад. Каталог остаётся набором кандидатов для проверки в конкретной сети; пользовательские конфиги не переписываются.
- Baseline и проверка блокировки теперь явно исключают тестовые соединения из основной очереди NFQWS2. Одного connmark было недостаточно: штатный firewall учитывает его не во всех режимах политики Keenetic.
- Маркирование тестовых соединений перенесено в OUTPUT. Временные правила ограничены worker, диапазоном портов и исходным локальным IP в conntrack: трафик клиентов LAN с такой же меткой исключения не попадает в тестовую очередь. Частичная установка откатывается; после сбоя удаляются также правила со старым DHCP-адресом. При потере правил или смене адресов результаты отбрасываются.
- Исправлено зависание запуска проверки, если firewall не позволил создать ни одного worker.
- При HTTPS-перенаправлениях каждое новое TCP-соединение получает отдельный тестовый порт. Локальные ошибки выделения порта больше не считаются блокировкой DPI и останавливают автоподбор с понятной причиной.
- Успешный HTTP-ответ при отсутствии пакетов в тестовой NFQUEUE больше не засчитывается стратегии: раньше это мог быть запрос через AWG/VPN. Цели внутри одной очереди проверяются последовательно; параллельные workers сохранены. Панель отдельно показывает неопределённые результаты локальной проверки.
- Если аргументы кандидата изменились, новый успешный тест обновляет сохранённую стратегию даже при меньшей измеренной скорости: старые параметры не сохраняются из-за прежнего рейтинга.
- Добавлены регрессионные тесты параметров TCP-фейков, изоляции очередей, восстановления firewall, отказа запуска workers, HTTPS-перенаправлений и локальных ошибок. На ARM64 Keenetic дополнительно проверены запросы с сертификатом, счётчики NFQUEUE, незасчитываемый запрос через VPN и полное удаление временных правил после теста.
- Сборка панели и AWG переведена на Go 1.26.9, `golang.org/x/net` обновлён до 0.60.0 с исправлениями безопасности HTTP/TLS; обязательная проверка уязвимостей сохранена.

## [v1.7.49] — 2026-10-08

Исправлена работа нескольких WAN-интерфейсов в NFQWS2 и NFQUEUE bypass.

- Списки вроде `eth4,eth3,eth2.4` автоматически преобразуются в `eth4 eth3 eth2.4`: штатный firewall NFQWS2 получает три отдельных интерфейса, а VLAN-имя `eth2.4` сохраняется целиком. Поддерживаются пробелы, запятые, смешанные разделители и удаление повторяющихся интерфейсов.
- Нормализация применяется при сохранении и импорте конфигов, перед запуском, перезапуском, обновлением движка и применением bypass. При восстановлении старого конфига с действительным DNS-кешем исправляются также родительские firewall-правила без повторного разрешения доменов.
- Общий загрузчик WAN-интерфейсов понимает такой же формат, включая одинарные/двойные кавычки и простое присваивание без кавычек. Некорректное имя интерфейса возвращает понятную ошибку до изменения firewall.
- TCP/UDP-порты, стратегии, комментарии и динамические shell-выражения не переписываются. Автоматическое исправление файла сохраняет его права и владельца; логика общая для Keenetic/Entware и OpenWrt.
- Добавлены регрессионные тесты сохранения, импорта и применения IPv4/IPv6: исходный список воспроизводит ошибку в изолированном init, исправленный создаёт правила отдельно для каждого интерфейса.

## [v1.7.48] — 2026-10-06

Синхронизация TG WS Proxy с Flowseal v1.11.1.

### Telegram

- Перенесены сетевые изменения Flowseal `tg-ws-proxy` до ревизии `18175fb4fe567cf6aef61f9d883eff010c9e66a8`: HTTP/2 для медиа через CF, обновлённая работа WS-пула, задержка повторных TCP-подключений и исправление обработки ошибки 404.
- Несколько медиа-потоков могут использовать одно HTTP/2 TLS-соединение. Ответы передаются по готовности, поэтому ожидающий запрос не задерживает соседние потоки. Новый маршрут применяется после CF Worker и перед CF WebSocket; обычные подключения, test DC, plain-WS и SOCKS5 сохраняют прежние резервные маршруты.
- Добавлен переключатель «HTTP/2 для медиа через CF». Он включён по умолчанию, в том числе после обновления старого конфига; явно выключенная настройка сохраняется. В статистике показаны H2-подключения, TCP-соединения транспорта, запросы, повторы и ошибки.
- HTTP 404 и отрицательные MTProto-ошибки передаются затронутому клиенту, чтобы Telegram мог восстановить сессию. Остальные каналы и CF-домен продолжают работать. Ограничены размер пакета, очереди запросов и ответов, память истории и число повторных отправок; повторная отправка приостанавливается, пока клиент не принимает данные.
- Прямой WS-маршрут использует готовые соединения пула. При пустом пуле клиент сразу переходит к резервным маршрутам, а пул пополняется в фоне. Размер пула `0` отключает прямой WS; production и test DC имеют отдельные пулы. Готовый сокет становится доступен без ожидания других подключений; закрытые удалённой стороной сокеты обнаруживаются и заменяются в фоне.
- TCP fallback повторяет неудачные подключения с задержкой от 30 секунд до часа и допускает одну одновременную проверку адреса. Успех сбрасывает задержку; отмена запроса не помечает адрес недоступным. Ошибки начальной записи и закрытия WebSocket обрабатываются корректно.
- TLS-проверка, сертификаты Entware, сохранённые секреты, порты и DC-редиректы сохранены. H2 использует общий лимит TLS-подключений и стандартный транспорт Go; отдельный Python-процесс не требуется. SNI fronting остаётся опциональным и выключенным по умолчанию.

### Проверки

- Зависимость сборки интерфейса `source-map-js` обновлена до `1.2.2`, исправляющей [GHSA-68fv-2mgg-jv7q](https://github.com/advisories/GHSA-68fv-2mgg-jv7q). Аудит npm проходит без уязвимостей.
- Добавлены тесты реального HTTP/2 с локальным TLS-сервером: параллельные потоки на одном TCP-соединении, независимый порядок ответов, ошибки HTTP/MTProto, ограничения очередей, повторные отправки, отмена и закрытие.
- Проверяются framing трёх режимов MTProto, FakeTLS и частичные записи, порядок резервных маршрутов, разделение test DC, пополнение WS-пула, TCP backoff и совместимость старых настроек в API и интерфейсе.

## [v1.7.46] — 2026-10-05

Резервные DNS-маршруты для Shadow DNS при недоступности провайдера.

### DNS Server

- Если DNS провайдера ещё не найден, не отвечает или возвращает ошибку, запрос автоматически переходит на настроенные DNS-маршруты DNS Server. Используется подходящая группа DoH или пул по умолчанию; режим «Только VPN» и отключённые методы сохраняются.
- После сбоя проверка провайдера повторяется при следующем запросе без кеша, не раньше чем через 30 секунд. Одновременно выполняется одна проверка восстановления; остальные запросы используют резерв. После успешного ответа приоритет снова получает провайдер. Дополнительного фонового опроса нет.
- TTL ответов из резерва ограничен 30 секундами в кеше сервера и у клиентов. Более короткие TTL сохраняются; отрицательные ответы, EDNS и подписи DNSSEC обрабатываются корректно. Обычные ответы провайдера продолжают кешироваться по прежним правилам.
- В карточке Shadow DNS показаны резервный режим, причина сбоя и время следующей возможной проверки. Журнал и счётчики показывают фактический маршрут ответа, а планировщик — доступные методы резерва. Состояние резерва включено в диагностический JSON.
- Получение новых DNS через кнопку обновления DHCP разрешает немедленную повторную проверку, но не объявляет провайдера доступным до получения DNS-ответа. Отмена запроса и остановка сервиса не включают резерв; корректный NXDOMAIN также не считается сбоем.
- Добавлены проверки перехода на резерв, тайм-аутов, кеша, восстановления, конкурирующих запросов, групп DoH, VPN-only, отключённых методов и сохранения подписей DNSSEC после ограничения TTL. Общая логика применяется на Keenetic/Entware и OpenWrt 24/25+.

## [v1.7.45] — 2026-10-04

Диагностика Shadow DNS включается по необходимости.

### DNS Server

- В карточке Shadow DNS добавлен переключатель диагностики. Сбор подробной истории по умолчанию выключен; ошибки DNS сами его не включают.
- Переключатель применяется сразу, без сохранения настроек, перезапуска DNS или обновления DHCP. Выключение прекращает запись событий и очищает историю. После запуска приложения диагностика снова выключена.
- Когда диагностика выключена, дополнительный захват DHCPINFORM и подробный диагностический разбор журнала не запускаются. Автоматическое получение DNS из штатного DHCP, кеш и сохранённые адреса продолжают работать.
- Включённая диагностика показывает этапы поиска и позволяет скопировать отчёт или скачать JSON. Запоздавшие события старой попытки не появляются после выключения и повторного включения.
- Прошли 391 проверка Shadow DNS на Keenetic ARM64 и 207 тестов интерфейса. Проверены выключение во время захвата, повторное включение, очистка истории и сохранение рабочего DNS и кеша. Переподключение WAN для этих проверок не выполнялось.

## [v1.7.44] — 2026-10-04

Получение Shadow DNS через штатное обновление DHCP Keenetic без ожидания очередной аренды.

### DNS Server

- В карточку Shadow DNS добавлена кнопка «Получить DNS сейчас». После подтверждения панель запускает одно штатное обновление DHCP текущего WAN и получает DNS из ответа. Этот способ не требует поддержки DHCPINFORM на стороне провайдера.
- Перед обновлением проверяются активный WAN, его адрес, физический интерфейс Keenetic и работающий штатный DHCP-клиент. Наблюдение DHCP включается до отправки команды. Адреса DNS по-прежнему определяются автоматически; ручной ввод и подстановка публичных DNS не добавлены.
- Операция не выполняется по расписанию. Интерфейс предупреждает о возможном кратком прерывании интернета; повторные нажатия ограничены пятью минутами. Панель показывает, получены ли DNS, пришёл ли ответ без DNS или ответ пока не наблюдался. События включены в копируемую диагностику.
- Исправлено повторное использование DHCP transaction ID: Keenetic может сохранять его между обновлениями аренды. Новый наблюдавшийся REQUEST теперь позволяет принять следующий ответ с тем же ID; ответ без нового запроса не обновляет аренду. Срок хранения отсчитывается от отправки запроса.
- Добавлен разбор игнорируемых DNS в старом формате журнала `Dhcp::Client: name server … is ignored.`. Проверки связи с текущим WAN, ACK, адресом и временем сохраняются.

### Проверки и ограничения

- На подключённом Keenetic проверено штатное обновление с заранее включённым захватом: получен DHCPACK с DNS, WAN-адрес сохранился, 15 контрольных ping прошли без потерь. Это проверка одного устройства; отсутствие краткого переподключения на других прошивках и сетях не гарантируется.
- Полный путь нового действия проверен с имитацией отсутствующего штатного DNS и неподдерживаемого DHCPINFORM: DNS получен за 0,52 с, восстановлен из кеша после повторного чтения, повторная команда заблокирована. Прошли 385 проверок Shadow DNS на Keenetic ARM64, тесты Go-приложения, `go vet` и 204 теста интерфейса.
- Если обычный DHCPACK не содержит DNS, получить отсутствующий адрес из него невозможно. Результат на удалённом роутере друга ещё требует проверки.
- Получение DNS на OpenWrt 24/25+ через `ubus` сохраняется; действие обновления DHCP относится только к Keenetic.

## [v1.7.43] — 2026-10-04

Резервное автоматическое получение Shadow DNS из штатного DHCP-обмена Keenetic.

### DNS Server

- Добавлено пассивное наблюдение DHCPREQUEST → DHCPACK самого Keenetic, когда DNS отсутствует в штатном выводе. Получение адресов из option 6 больше не зависит только от поддержки DHCPINFORM провайдером.
- Принимаются только ответы на наблюдавшийся запрос текущего WAN: проверяются MAC, транзакция, адрес клиента, выбранный DHCP-сервер, формат и контрольные суммы. Сторонние пакеты отсекаются фильтром MAC и DHCP-портов в ядре.
- DNS сохраняется до окончания аренды, переживает перезапуск сервиса в пределах той же загрузки роутера и перепроверяется по текущему WAN. Новая аренда обновляет DNS; NAK и ACK без DNS отменяют старую информацию. Старые записи журнала, включая разные имена одного интерфейса, не перекрывают более свежее наблюдение.
- Наблюдатель не отправляет пакеты, не занимает UDP 68 и не перезапускает WAN. Между пакетами он спит в системном ожидании; буферы, число транзакций и история ограничены. Захват останавливается вместе с DNS-сервисом или при утрате подтверждённого WAN.
- В диагностику добавлены возраст и остаток DHCP-аренды, количество найденных DNS и причины непринятия записей журнала. Для штатного DHCP видны время начала наблюдения, количество запросов и связанных ответов, результат и срок аренды. Сырые пакеты и полные журналы не экспортируются.
- Устранены ошибки повторного применения старого DHCP-наблюдения к более свежему кешу, обработки отменённого запроса и истечения аренды во время проверки WAN. Действующая сохранённая аренда не требует повторных DHCPINFORM.

### Проверки и ограничения

- Проверены парсер, ложные и запоздавшие ответы, срок аренды, сохранение и восстановление кеша, отмена запросов, остановка наблюдателя и фильтрация пакетов ядром на Keenetic ARM64. Тестовые пакеты передавались внутри локальных тестовых сокетов; WAN не переподключался.
- Первый результат пассивного наблюдения появится только после штатного DHCP-обновления Keenetic — ожидание может занять несколько часов. Если провайдер не передаёт DNS и в обычном DHCPACK, адрес автоматически получить невозможно. Исправление на удалённом роутере друга ещё требует подтверждения.
- При нескольких WAN наблюдается один проверенный интерфейс. Получение DNS на OpenWrt 24/25+ через `ubus` сохраняется.

## [v1.7.42] — 2026-10-04

Встроенная диагностика Shadow DNS и захват DHCP без SSH и установки tcpdump.

### DNS Server

- В блок Shadow DNS добавлены раскрываемая диагностика, копирование отчёта и скачивание JSON. При первой ошибке подробности открываются автоматически. Копирование поддерживает HTTP-панель роутера; при запрете буфера обмена можно скачать файл.
- Отчёт содержит версию приложения и платформу, этапы чтения DNS Keenetic/OpenWrt, проверку WAN, сохранённый DHCP-сервер, режим unicast/broadcast, длительность и время следующей попытки.
- Краткий встроенный захват показывает исходящий DHCPINFORM и входящие ответы текущей транзакции на WAN. Отдельные счётчики DNS-сервиса помогают отличить видимый на интерфейсе ответ от ответа, дошедшего до сокета и прошедшего проверки.
- Захват ограничен IPv4 DHCP 67/68 на выбранном WAN и временем текущей попытки. Используется фильтр ядра, ограниченный буфер и неблокирующее чтение; дополнительного ожидания, фонового процесса и записи пакетов на диск нет. Если захват недоступен, это отражается в отчёте, а работа DNS продолжается прежним способом.
- В памяти хранится не более 6 попыток по 48 событий. Сырые пакеты, сторонние DHCP-транзакции, конфигурации VPN и полные журналы Keenetic не экспортируются.
- Чтение статуса не ждёт завершения DHCP и не запускает обнаружение. Попадания в кеш не стирают историю. Панель различает последний результат, активную попытку и ожидание повторной проверки.

### Проверки

- На Keenetic ARM64 прошли 197 проверок Shadow DNS; живая проверка встроенного захвата увидела broadcast INFORM и соответствующий ACK, а повторный вызов использовал кеш без новой отправки DHCP.
- Проверены фильтрация постороннего трафика ядром, неверные и усечённые пакеты, соответствие транзакции, ограничения истории, копирование снимков и конкурентное чтение статуса. В CI добавлена проверка гонок для DNS route и DNS server.
- Прошли 198 тестов интерфейса, проверка TypeScript и production-сборка.
- Это диагностическое обновление: оно не меняет выбор DNS или правила принятия DHCP-ответов и само по себе не подтверждает устранение тайм-аута на удалённом Keenetic.

## [v1.7.41] — 2026-10-04

Исправление повторного обнаружения DNS провайдера на Keenetic, когда известный
DHCP-сервер не отвечает на адресный DHCPINFORM.

### Shadow DNS на Keenetic

- После тайм-аута запроса к сохранённому DHCP-серверу следующая попытка использует broadcast через проверенный активный WAN. Ранее наличие сохранённого сервера навсегда исключало этот путь, и приложение повторяло неуспешный unicast.
- Сохранены пауза 30 секунд между неудачными попытками, окно ответа 1,2 секунды и общий лимит обнаружения 2 секунды. Переход к broadcast не запускает вторую сетевую попытку в том же проходе.
- Успешный broadcast обновляет DHCP-сервер и DNS-параметры в существующей записи интерфейса. Имена `ISP` и `GigabitEthernet1` для одного проверенного WAN не создают дубли.
- Повторное чтение прежнего ACK из журнала не возвращает старый DHCP-сервер поверх только что обнаруженного. Более новый ACK с другим сервером может обновить запись; результат переживает перезапуск сервиса.
- Найденные DNS сохраняют пятиминутный кеш и обновляются заранее. Неудачное обновление не продлевает TTL, а истёкший во время проверки ответ больше не возвращается из кеша.
- DHCP-аренда, адрес WAN и настройки DNS роутера не изменяются. Публичные DNS вместо провайдерских не подставляются; OpenWrt продолжает получать сведения DNS через ubus.

### Проверки и ограничения

- Захват на удалённом Keenetic показал исходящий DHCPINFORM к сохранённому серверу без ответа. Регрессионный тест на v1.7.4 воспроизвёл бесконечный возврат к unicast вместо перехода к broadcast.
- Добавлены проверки перехода после тайм-аута, ограничения повторов, неудачного обновления кеша, истечения TTL, отмены запроса, сопоставления интерфейсов, старых записей журнала и сохранения нового сервера после перезапуска.
- Прошли 185 проверок Shadow DNS на Keenetic ARM64. Отдельная живая проверка получила DNS и повторно использовала кеш, без изменения работающего сервиса или конфигурации роутера.
- Исправлен подтверждённый дефект клиента. Ответ DHCP-сервера конкретного провайдера на broadcast ещё требует проверки на удалённом устройстве: поддержка DHCPINFORM на стороне провайдера не гарантируется.

## [v1.7.4] — 2026-10-04

Совместимость Shadow DNS с ответами DHCP-серверов провайдера через relay
и более точная диагностика DHCPINFORM.

### Shadow DNS на Keenetic

- Исправлено отклонение корректных DHCPINFORM ACK с заполненным адресом DHCP relay (`giaddr`). Такой ответ может приходить при подключении напрямую к сети провайдера.
- IP источника ответа больше не обязан совпадать с DHCP server identifier (option 54): протокол допускает разные адреса у сервера с несколькими интерфейсами. Для последующих запросов запоминается именно option 54; при запросе известному серверу его идентификатор по-прежнему должен совпадать.
- Приём ответа от известного сервера больше не отсекает альтернативный IP источника на уровне сокета. Обоим режимам применяется фильтр DHCP-пакетов; сохраняются привязка к WAN, проверка адреса клиента, случайной транзакции, MAC, типа ACK, контрольной суммы и DNS-параметров.
- Ошибка ожидания различает отсутствие ответа на текущую транзакцию и получение ответа, отклонённого проверками. Посторонние пакеты не подменяют эту диагностику; содержимое пакетов не выводится.
- Запрос не продлевает и не освобождает DHCP-аренду, не меняет WAN, не увеличивает частоту повторов и не подставляет публичные DNS вместо провайдерских.

### Проверки и ограничения

- Добавлены регрессионные проверки relay, разных адресов источника и server identifier, недопустимых адресов, неверной транзакции, фильтра сокета и диагностики тайм-аутов.
- Прошли тесты пакетов приложения, Linux-проверка `go vet` и 175 проверок Shadow DNS на Keenetic ARM64. Отдельная живая проверка автоматически получила DNS провайдера и повторно использовала кэш, без изменения работающего сервиса и конфигурации роутера.
- Исправлены подтверждённые ограничения реализации. Причина тайм-аута на конкретном удалённом Keenetic пока не подтверждена захватом пакетов: отсутствие поддержки DHCPINFORM или блокировка ответа также возможны.

## [v1.7.3] — 2026-10-04

Исправлен запуск DNS через VPN на OpenWrt, когда таблица маршрутизации DNS
ещё не создана.

### DNS Server на OpenWrt

- Исправлена ложная ошибка `refusing to overwrite occupied DNS route table 701`. Полная версия `iproute2` возвращает для отсутствующей таблицы сообщение `FIB table does not exist` и ненулевой код завершения. Панель ошибочно принимала этот текст за существующие маршруты и запрещала создание таблицы.
- Теперь точная диагностика отсутствующей таблицы обрабатывается как пустая таблица. Это позволяет создать DNS-маршрут через WARP/AWG, выполнять DoH-запросы, загружать списки AdGuard и пройти проверку перед подключением DNS Server к OpenWrt. Общая обработка применяется также к прямым DNS-маршрутам NFQWS и Shadow DNS.
- Защита реально занятых таблиц сохраняется. Ошибки доступа, отмена, тайм-ауты, вывод с маршрутами и неизвестные сообщения не разрешают перезапись. Поддержаны сообщения IPv4 и IPv6 с проверкой семейства.

### Проверки

- Диагностика подтверждена выводом с OpenWrt пользователя. Ошибка воспроизведена в Linux ARM64-тестах до исправления; после него проходят создание новой таблицы, сохранность чужих маршрутов, обработка ошибок и восстановление маршрута после пересоздания туннеля.
- Настройки DNS и VPN при обновлении сохраняются. Доступа к самому OpenWrt для проверки реальных DoH-запросов нет; после обновления повторите проверку DNS и подключение в карточке «DNS OpenWrt».

## [v1.7.2] — 2026-10-04

Автоматическое подключение DNS Server к OpenWrt, перенос DNS-настроек между
роутерами и обнаружение DNS провайдера на чистых установках Keenetic.

### DNS Server: импорт на другой роутер

- При отсутствии исходного Amnezia-подключения импорт предлагает режим «Автоматически» и доступные подключения нового устройства. Перенос больше не блокируется из-за несовпадающих идентификаторов VPN или отсутствия настроенных туннелей.
- Автоматическое сопоставление учитывает отпечаток подключения; одинаковое имя или идентификатор другого сервера не считаются совпадением. Выбранная вручную замена повторно проверяется перед применением.
- Режим «Только VPN» сохраняется: импорт с автоматическим выбором не разрешает скрытый переход DNS-запросов напрямую. Если подходящего VPN пока нет, настройки можно перенести заранее.
- Недоступный LAN-адрес из исходного JSON адаптируется к адресу нового роутера с пояснением в предварительной проверке. Проверка собственного upstream, занятых портов, конкурирующих изменений и восстановление предыдущих настроек при неудачном запуске сохраняются.

### Shadow DNS: чистые установки Keenetic

- Исправлен запуск штатного `ndmc` из Entware: только дочерняя команда использует библиотеки KeeneticOS вместо несовместимых библиотек Entware. Это устраняет подтверждённый случай `ndmc: initialization failure`, из-за которого Shadow DNS не мог прочитать данные провайдера.
- Ошибки чтения KeeneticOS больше не маскируются сообщением об ожидании DHCP/PPP. Диагностика отличает текущий сбой команды от старой записи в системном журнале и не раскрывает содержимое журнала.
- Когда журнал уже не содержит DHCP-аренду и адрес DHCP-сервера неизвестен, добавлено начальное обнаружение через DHCPINFORM. Оно разрешено только на проверенном физическом WAN с действующим адресом и основным маршрутом; LAN и VPN не используются для такого запроса.
- Обнаружение запрашивает только параметры DNS, не меняет IP или аренду, не перезапускает WAN и не занимает UDP-порт штатного DHCP-клиента. Адрес шлюза не подставляется вместо адреса DNS-сервера.
- Ответы проверяются по интерфейсу, IP, MAC, случайному идентификатору транзакции и идентификатору DHCP-сервера. Пакеты постороннего UDP-трафика отсеиваются фильтром сокета; ожидание и частота повторных попыток ограничены. Успешные ответы кэшируются, а внутренний тайм-аут не запускает повторное обнаружение на каждом DNS-запросе.
- Проверенный DHCP-сервер сохраняется для последующих запросов с повторной проверкой текущего WAN. Это не создаёт фиктивную аренду DNS и не переносит сведения между загрузками устройства.

### OpenWrt 24/25+: автоматическое подключение DNS Server

- В разделе DNS Server добавлена карточка «DNS OpenWrt»: выбор интерфейса и экземпляра dnsmasq, применение и восстановление прежнего DNS. На Keenetic используется прежняя инструкция подключения.
- Кнопка «Подключить DNS Server» задаёт `Use custom DNS servers` выбранного интерфейса и отключает автоматический DNS этого интерфейса. Поскольку UCI принимает здесь только IP, выбранный dnsmasq дополнительно направляется на фактический IP и порт локального DNS Server. Перед изменениями проверяются ответы UDP и TCP работающего сервиса.
- Обычные upstream выбранного dnsmasq заменяются локальным сервисом; специальные правила для отдельных доменов сохраняются. Изменение действует на все сети этого экземпляра dnsmasq. Shadow DNS продолжает получать адреса провайдера из данных OpenWrt, включая `inactive.dns-server`.
- Сохраняется резервная копия четырёх изменяемых параметров, включая отсутствующие значения и списки. Проверяются актуальность просмотренной конфигурации, обнаруженные несохранённые UCI-изменения и конфликты с внешними изменениями. Операции панели и команды восстановления сериализуются, при ошибке выполняется попытка отката; незавершённая операция сохраняет данные для восстановления.
- Поддерживаются именованные и анонимные экземпляры dnsmasq: изменение внутреннего `cfg…`-идентификатора после сохранения не теряет привязку. Неоднозначность или перестановка экземпляров останавливает автоматическую перезапись.
- Перед отключением DNS Server, сменой его адреса/порта или удалением панели восстанавливаются прежние настройки OpenWrt. Конфликт останавливает операцию, сохраняя резервную копию. Перезапуск и обновление с прежним адресом сохраняют привязку; после смены адреса подключение применяется заново.
- Клиентские DNS-настройки вручную не перехватываются. Внешние конфиги dnsmasq могут задавать дополнительные upstream и показываются как предупреждение. Одновременное изменение этих параметров в LuCI/SSH и панели не поддерживается; перечитывание конфигурации dnsmasq может вызвать короткую паузу DNS.

### Установка и обновление

- Опубликован официальный установщик на GitHub Pages: скрипт и бинарники панели загружаются с `omn1z.github.io` без перехода на `release-assets.githubusercontent.com`. Он автоматически определяет платформу и архитектуру, проверяет SHA-256 файлов и передаёт проверенный бинарник обычному установщику.
- В инструкции добавлена общая команда с подготовкой HTTPS-загрузчика для Keenetic/Entware и OpenWrt с opkg или apk. Раздельные инструкции для OpenWrt до 24.10 и 25+ сохранены.
- Публикация установщика синхронизируется с завершённым стабильным релизом; предыдущий стабильный выпуск сохраняется для уже скачанных установочных скриптов. Проверка TLS остаётся включённой.

### Проверки

- Локально прошли тесты и `go vet` всех пакетов приложения, 187 тестов интерфейса, сборка интерфейса, проверки установки/удаления и 17 тестов публикации установщика. Linux ARM64-тесты новой UCI-интеграции прошли на Keenetic с имитацией команд OpenWrt, без изменения его сети.
- Добавлены регрессионные тесты импорта DNS на другой роутер, окружения `ndmc`, отмены и ошибок обнаружения, начального DHCPINFORM, проверки WAN и сохранения найденного DHCP-сервера.
- На Keenetic проверен сценарий без исторической DHCP-записи: DNS провайдера получен автоматически, повторное чтение использует кэш. На устройстве друга подтверждено восстановление `ndmc` с системными библиотеками.
- Добавлены тесты UCI-привязки и восстановления, ошибок применения, конфликтов, анонимных экземпляров dnsmasq, жизненного цикла сервиса, API и состояния интерфейса. Живой OpenWrt и Keenetic друга для установки этого выпуска недоступны: окончательная проверка на этих устройствах остаётся за пользователями.

## [v1.7.1] — 2026-10-03

Исправления автоподбора NFQWS2, маршрутизации AWG и автоматического определения
DNS провайдера. Добавлен раздел ARP Block для штатной изоляции Wi-Fi клиентов Keenetic.

### NFQWS2: защита HTTPS при автоподборе

- Исправлен случай, когда автоподбор заменял рабочую стратегию TLS/443 на профиль только для HTTP/80. После такой замены новые HTTPS-соединения могли завершаться ошибками или тайм-аутами, хотя уже открытые соединения и QUIC продолжали работать.
- Текущая проверка использует HTTPS по IPv4/TCP/443 и теперь отбирает совместимые стратегии по фактическим аргументам, а не подписи протокола. Учитываются фильтры портов, IPv4, TLS и payload отдельных Lua-инструкций; HTTP/QUIC-профили не получают ложный успешный результат этой проверки.
- Перед автоматическим применением повторно проверяются аргументы победителя и успешность всех целей. Отменённый или ошибочный запуск не применяется; неподходящий результат отклоняется до изменения конфига и резервной копии. Чтение результатов использует согласованный снимок состояния.
- Ручное применение HTTP-стратегий и редактирование конфига остаются доступны. Это исправление совместимости профилей с HTTPS-проверкой, а не добавление отдельных тестов HTTP и QUIC.

### AWG: домены на общих CDN-адресах

- Явное правило VPN теперь направляет домен через выбранный туннель и тогда, когда DNS возвращает общий адрес CDN. Ранее такой адрес мог быть пропущен защитой общих CDN и сайт продолжал открываться напрямую, несмотря на правило AWG.
- Исправление применяется к подготовке списков, DNS-обучению и обработке SNI; установка адреса в маршрут по-прежнему завершается до выдачи DNS-ответа клиенту. Защита от глобальных прямых исключений для общих CDN сохраняется.
- Маршрутизация остаётся основанной на IP: другие домены на том же точном IP могут попасть в то же правило. Целая сеть CDN автоматически в VPN не добавляется.

### Shadow DNS: восстановление DNS провайдера на Keenetic

- Неполная запись DHCP-обновления без списка DNS больше не удаляет ранее полученные адреса, пока действует их подтверждённый срок. Срок старых данных не продлевается искусственно; смена WAN, адреса, загрузки устройства или истечение аренды учитываются отдельно.
- Если штатные данные Keenetic не содержат DNS, добавлен запрос DHCPINFORM к ранее определённому DHCP-серверу активного WAN. Он запрашивает только параметры DNS, не обновляет и не освобождает аренду, не меняет адрес интерфейса и не занимает UDP-порт штатного DHCP-клиента.
- Ответ проверяется по серверу, интерфейсу, адресу клиента, MAC и идентификатору транзакции. Ожидание ограничено 1,2 секунды; успешные ответы кэшируются, а повторные неудачные попытки имеют паузу, чтобы не создавать постоянные запросы.
- Автоматический выбор сохраняется без ручного поля DNS и без скрытой подстановки публичного резолвера. OpenWrt продолжает получать параметры DNS через штатные данные ubus.

### ARP Block

- В разделе «Сервисы» появился ARP Block: просмотр сегментов, SSID и подключённых Wi-Fi клиентов, включение штатной `peer-isolation` Keenetic для выбранного сегмента.
- Изменение требует подтверждения, проверяет актуальность конфигурации и результат применения. При ошибке сохранения выполняется попытка отката. Запуск панели сам по себе не меняет изоляцию; обработка пакетов остаётся у Keenetic.
- Возможность действует на всех Wi-Fi клиентов выбранного сегмента. Индивидуальные MAC-исключения, изоляция проводных клиентов между собой и запрет доступа к DNS/службам самого роутера в эту реализацию не входят. Это не гарантия полного сокрытия устройств в общей сети.
- На OpenWrt раздел сообщает об отсутствии управления изоляцией из панели и направляет к настройке изолированной сети в LuCI.

### Проверки и обновление

- Добавлены регрессионные тесты несовместимых стратегий и защиты автоприменения, общих CDN, сохранения DHCP-данных и разбора/отмены DHCPINFORM, а также сервиса, API и состояния интерфейса ARP Block.
- На Keenetic ARM64 проверены восстановление HTTPS YouTube, маршрутизация сайта через AWG и автоматическое получение DNS. Новые изменения OpenWrt проверяются платформенными тестами и сборками; живой OpenWrt в этой серии проверок не использовался.
- Обновление сохраняет настройки и правила. После установки перезагрузите открытую страницу панели для загрузки нового интерфейса. Если прежний автоподбор уже сохранил неподходящую стратегию, обновление не угадывает её замену: восстановите свою рабочую стратегию либо запустите подбор заново.

## [v1.7.0] — 2026-10-03

Новый редактор и проводник стратегий NFQWS2, тема shadcn Neutral / Rhea,
Shadow DNS, перенос настроек DNS и правил AWG, исправления кэша, маршрутизации
и ARP на Keenetic. Ниже перечислены изменения после v1.6.16.

### Интерфейс и редактор NFQWS2

- Светлая и тёмная темы используют палитру shadcn **Neutral**, стиль **Rhea**, шрифт **Inter** для текста и заголовков и малые скругления. Обновлены общие кнопки, поля, переключатели, диалоги, карточки и таблицы; интерактивные компоненты используют Base UI. Inter включён в сборку и не требует обращения к серверу шрифтов.
- Выпадающие списки во всех разделах переведены на общий Select на Base UI в стиле shadcn Rhea, включая ранее отдельные нативные списки. Общие Switch приведены к размерам Rhea; исправлены доступные имена, фокус и отображение ошибок. Изменения распространяются на весь интерфейс, а не только на настройки NFQWS2.
- Автоматика NFQWS2 вынесена в отдельную вкладку. Структурированный редактор содержит параметры запуска, базовую стратегию HTTP(S), стратегии QUIC и UDP, пользовательскую стратегию, IPSET и режим работы. Неизвестные параметры, комментарии и дополнительные аргументы сохраняются; сложные shell-конструкции остаются доступны в полном конфиге.
- Режим работы переключается тремя видимыми кнопками **`auto` / `list` / `all`** вместо выпадающего списка, по образцу nfqws-keenetic-web. Выбор доступен с клавиатуры и сохраняет остальные аргументы настройки; пользовательский режим помечается отдельно.
- CodeMirror добавляет подсветку Shell и Lua, поиск на русском языке, историю отмены, сочетание клавиш для сохранения и проверку скобок. Смена темы сохраняет черновик и историю правок.
- Для отдельных блоков стратегий добавлен разбор аргументов NFQWS: флаги, числа, переменные, пути, Lua-функции и их параметры выделяются отдельно, включая многострочные значения внутри кавычек полного `nfqws2.conf`. Палитра основана на цветах VS Code, используемых в nfqws-keenetic-web, с сохранением нейтрального фона интерфейса; подсветка согласована между полным конфигом и фрагментами стратегий.
- В `TCP_PORTS` и `UDP_PORTS` отдельно подсвечиваются все номера портов, запятые и границы диапазонов через `:` — в значениях с кавычками и без них.
- Подсказки редактора проверяют литеральные пути к конфигам, спискам, блобам и Lua на роутере. Исправление доступно для одного пути при наведении или сразу для всего файла; учитываются `/opt/etc/nfqws2` на Keenetic и `/etc/nfqws2` на OpenWrt. Подстановки shell/Lua не исполняются и не переписываются.

### File Explorer и архивы стратегий

- Проводник показывает дерево папок, вложенные каталоги и навигационную цепочку для конфигов, списков, блобов, Lua и shell-скриптов. Поиск работает внутри выбранной папки; переход между папками сохраняет открытый черновик.
- В проводнике и редакторе списков файлы разделены на «Текущие» и «Оригинальные» (`.list-opkg`, включая сжатые копии). Категории не меняют пути файлов; поиск и счётчики учитывают выбранную категорию, а открытый черновик сохраняется при переключении.
- Кнопка «Дедуп поддоменов» в редакторе списков удаляет обычные записи, уже покрытые родительским доменом в том же списке, без добавления новых доменов. Сохраняются точные правила `^`, комментарии, порядок и формат оставшихся строк; учитывается первое вхождение домена, определяющее режим NFQWS2. Изменяется только черновик до нажатия «Сохранить»; операция отдельно отменяется через «Отменить» или Ctrl+Z. Неоднозначный формат и слишком длинные строки оставляются без изменений с предупреждением.
- Drag & Drop загружает файлы и папки с сохранением вложенной структуры в допустимых каталогах; доступны обычный выбор файлов и выбор папки. Существующий файл заменяется только после подтверждения.
- Меню по правой кнопке мыши и кнопка **`···`** дают доступ к открытию, скачиванию и удалению файла. Удаление требует подтверждения; действующий основной конфиг защищён от удаления. Меню доступно также с клавиатуры и на мобильном экране.
- В таблице отображается время изменения файлов и папок из файловой системы роутера, в часовом поясе браузера; подсказка показывает секунды и зону. Для папки это время изменения самого каталога, а не самого нового вложенного файла. На узких экранах дата остаётся под именем.
- Редактор защищает несохранённые изменения при открытии другого файла и предупреждает, если файл поменялся после загрузки. Поздний ответ на старый запрос не заменяет уже открытый файл.
- ZIP-экспорт стратегии включает `nfqws2.conf`, `lists/`, `blobs/`, `lua/` и `scripts/`. Импорт поддерживает как полный архив, так и один конфиг, показывает предварительный просмотр и требует выбрать, сохранить свои userlist/autolist или применить входящие.
- Перед импортом создаётся резервный архив. Именованные снимки позволяют сохранить текущую стратегию перед экспериментом, скачать её и восстановить позже. Ошибка импорта вызывает откат; изменения файлов после предварительного просмотра требуют повторной проверки.
- Архивы и загрузки проверяются на допустимые пути, размер и тип файлов; выход за управляемые каталоги и обход через символические ссылки запрещены. Блобы и gzip сохраняются побайтно, для текстовых конфигов и списков нормализуются окончания строк Windows. Импорт скриптов не запускает их и не перезапускает NFQWS автоматически.

### Версии NFQWS2 и NFQUEUE bypass

- Версия пакета `nfqws2-keenetic` из `opkg`/`apk` и версия движка zapret2 теперь всегда остаются раздельными. Таймаут или ошибка чтения базы пакетов показывает неизвестное состояние и не подменяет версию пакета версией движка, устраняя ложное предложение обновления.
- Сравнение обновлений учитывает ревизии пакетов `-1` и `-r0`; установленная новая версия не предлагается к понижению. Отдельно различаются отсутствующий пакет, ошибка определения и вручную установленный движок.
- NFQUEUE bypass использует два поиска по `ipset hash:net` вместо двух правил на каждый IP. Сохраняются IPv4/IPv6, оба направления, CIDR и семантика `ACCEPT`; большие списки больше не требуют линейного обхода сотен правил.
- Адреса bypass готовятся отдельно, обновления панели и firewall hooks сериализуются, а ошибка заполнения или применения сохраняет предыдущую политику. Без поддержки ipset остаётся пакетная загрузка обычных правил; отсутствие или отказ `iptables-restore` не очищает работающую цепочку.

### DNS Server и Shadow DNS

- **Shadow DNS** направляет выбранные домены напрямую к DNS активного WAN. Правила — обычный список масок, например `*.ru`, `*.рф`, `*.vk.*`, `*.avito.*`; начальное `*.` включает сам домен и его поддомены, остальные звёздочки соответствуют одной целой DNS-метке. Поддерживаются кириллические домены.
- DNS для Shadow определяется автоматически через KeeneticOS или `ubus` OpenWrt 24/25+, включая доступные сведения DHCP. Ручного ввода адресов нет; старые ручные адреса игнорируются. Изученные сведения DHCP сохраняются с привязкой к WAN, загрузке роутера и сроку аренды, без повторной записи неизменённых данных.
- Shadow использует отдельный маршрут WAN и защиту от DNS-петли, сохраняя фильтр AdGuard, кэш, объединение одновременных запросов и DNS-обучение AWG. Остальные домены используют настроенный DoH/VPN; при недоступности DNS WAN совпавшие домены получают ошибку без скрытого перехода к публичному DNS. В панели видны источник ответа и отдельный счётчик Shadow.
- Экспорт всех сохранённых настроек DNS в JSON включает адрес и порт, состояние сервиса, пулы и bootstrap, выбор VPN, группы доменов, параметры кэша и планировщика, Shadow DNS, AdGuard, собственные правила и исключения. Несохранённая форма, рабочий кэш, счётчики, журнал и приватные VPN-ключи в экспорт не входят.
- Импорт показывает будущие адрес, порт и VPN до применения. Подключения сопоставляются по отпечатку публичных параметров; отсутствующее или неоднозначное совпадение требует выбора замены. Изменённые после просмотра настройки требуют повторной проверки; ошибка запуска возвращает прежнюю конфигурацию.
- Переключатель **«Планировщик DNS»** отключает фоновые проверки, сбор оценок и ранжирование, сохраняя обычные параллельные запросы и независимый fast-dns. Пулы с одной доступной включённой парой DoH и маршрута автоматически пропускают оценки и проверки до появления конкурента. Старые настройки и экспорты без этого поля сохраняют включённый планировщик.
- Кэш учитывает TTL ответов и кэширует NXDOMAIN/отсутствие нужного типа записи по подходящей SOA и SOA.MINIMUM. Регистр имени не создаёт отдельную запись; типы A/AAAA/HTTPS, параметры DNSSEC и EDNS разделяются. Ошибки, усечённые ответы и нулевые TTL не сохраняются.
- Одновременные одинаковые запросы используют одно общее обращение к провайдеру, с ограничением числа операций и ожидающих клиентов. Отмена одного клиента не прерывает остальных; очистка кэша не позволяет старому запросу заполнить его заново.
- Проверка домена, журнал и статистика различают **новый ответ**, **ответ из кэша** и **общий ответ**. Провайдер и VPN повторно использованного ответа показываются как первичный источник. Сохранение тех же работающих настроек или повторное включение DNS не сбрасывает кэш и счётчики.
- В журнале, последней DNS-операции и проверке домена видны фактический IP отправителя и UDP/TCP/API. Локальный DNS-посредник и проверка из панели помечаются отдельно; исходное устройство за посредником не угадывается.
- Журнал использует кольцевой буфер с пределом 128 КиБ. Панель получает только новые события по курсору; после перезапуска экземпляра журнала прежняя история не смешивается с новой.

### Маршрутизация AmneziaWG

- Общие настройки маршрутизации сохраняются независимо от выбранного VPN. Добавление или выбор подключения сохраняет открытую вкладку и редактор правил; параметры и ключи туннеля остаются у своего подключения.
- Переключатель **«Все поддомены»** расположен внутри полного редактора матчей и действует также на готовые списки. Включение учитывает домен и его поддомены, выключение делает обычные имена точными; сложные маски, регулярные выражения и IP сохраняют своё значение. Старые правила без поля сохраняют прежнюю семантику.
- Удаление VPN сохраняет связанные правила в состоянии **«Ожидает подключения»**, включая порядок, матчи, источники LAN, поддомены и резервные подключения. Для возврата в работу требуется выбрать замену; удалённые резервные подключения также можно заменить отдельно.
- Экспорт/импорт всех правил в JSON использует короткие отпечатки сервера, протокола и интерфейса. Единственное точное совпадение привязывается автоматически; другое или отсутствующее подключение требует ручной замены либо ожидания. Приватные ключи и пароли не экспортируются.
- Готовые списки включаются в экспорт как переносимые снимки без изменения исходных файлов. Импорт может добавить правила или заменить список; повтор после потерянного ответа не создаёт дубликаты, а изменение конфигурации другим клиентом требует повторной проверки.
- Опрос панели выполняется последовательно и приостанавливается на время настройки. Устаревший ответ не заменяет состояние после сохранения, чтение ограничено по времени, черновик сохраняется при неоднозначном результате записи. **«+ правило»** создаёт локальный черновик; отмена не добавляет пустое правило и не применяет маршруты.
- Кэш расширения списков и таблица DNS-правил учитывают ревизию изменений. Поддомены применяются после расширения без изменения общего списка; точные имена проверяются по таблице без отдельного регулярного выражения для каждого домена.
- DNS-обучение проверяет установку IP в маршруты **до выдачи ответа устройству**, учитывая IP-подсказки HTTPS/SVCB. Ошибка установки возвращает DNS-ошибку; подготовка DNS-данных выполняется до блокировки применения, исключая ожидание собственного DNS.
- Прогрев списков повторно использует известные IP и объединяет запросы одного имени. Неудачная попытка откладывает повтор на минуту; общий бюджет подготовки — 30 секунд, одного имени — 15 секунд. Резервный resolver запрашивает только недостающую семью адресов; TTL ответов устройствам не продлевается.
- Watchdog проверяет исправную политику без ежеминутной переустановки firewall и блокировки DNS. Обновление неизменённых ipset сохраняет изученные адреса и DNS-перехват; ошибка подготовки не очищает работающие наборы. `iptables-restore --noflush` сохраняет переходы до применения новой таблицы.
- Временная блокировка старого `iptables-restore` на Keenetic вызывает ограниченный повтор. После ошибки watchdog и восстановление VPN проверяют также ipset и DNS-перехват до подтверждения готовности. Панель показывает ход применения, ошибку и необходимость переподключить уже открытые соединения.

### Стабильность сети и статистика

- ARP Spoofing на Keenetic применяет MAC через штатный KeeneticOS/NDM, проверяя соответствие native bridge и интерфейса ядра. Исправлено расхождение MAC в Ethernet-заголовке и ARP-ответе, возникавшее при изменении только через `ip link`.
- Исходный MAC сохраняется до изменения; частично применённая настройка откатывается, выключение или исключение интерфейса возвращает его адрес. Режим AUTO выбирает проверенные LAN-мосты и исключает WAN. Периодическая проверка не переустанавливает неизменённый MAC и не рассылает gratuitous ARP без необходимости.
- Фоновая проверка firewall DNS не удерживает общий mutex маршрутов во время внешних команд. Ожидание xtables не блокирует обычное чтение доступных путей; остановка отменяет проверку, а её устаревший результат не восстанавливает остановленный hook.
- Опрос системы использует общий снимок `/proc` не чаще раза в секунду даже при нескольких клиентах. Исправлены учёт I/O wait, двойной подсчёт guest CPU и повторное использование PID. Панель поясняет: 100% CPU процесса соответствует одному ядру.

### Удалено

- Неработающая интеграция Pi-hole: сервис, контейнерный установщик, API, вкладка и альтернативная цепочка DNS. При обновлении сохраняется очистка старых перенаправлений на порт 5353; встроенный DNS Server и DNS-обучение AWG продолжают работать.

### Сборка и зависимости

- `npm test` автоматически находит и запускает регрессионные тесты интерфейса; эта проверка включена в общий скрипт сборки и CI.
- Сторонний плагин объединения UI заменён небольшим локальным сборщиком одного HTML. Он проверяет, что все локальные ресурсы встроены, и завершает сборку ошибкой при оставшихся ссылках. Удалена ненужная цепочка glob-зависимостей с уязвимой `braces` (GHSA-vfj7-8cjw-p6xm); это зависимость среды сборки, а не роутерного сервиса.
- Лицензии новых компонентов интерфейса и встроенного Inter включены в комплект сторонних лицензий.
- Служебная утилита `router-ssh` больше не содержит адрес и пароль тестового роутера по умолчанию: они задаются явно через флаги или `ROUTER_HOST`/`ROUTER_PASS`.

### Обновление и границы проверок

- Изменения проверены Go-тестами, тестами интерфейса, сборками Linux и нативными тестами на Keenetic ARM64. На роутере проверены перенос правил, DNS-кэш, общий ответ на одновременные запросы, Shadow DNS, проводник, разделение версий NFQWS2 и сохранение работающих VPN/настроек. Архивные операции с полной заменой стратегии проверялись в изолированных каталогах.
- Новые изменения для OpenWrt 24/25+ проверены тестами платформенных данных и сборками; живое устройство OpenWrt в этой серии проверок не подключалось. Поддержка OpenWrt, Fallback Connection List и фильтрация AdGuard из предыдущих релизов сохраняются.
- После обновления сохраните нужные черновики и перезагрузите открытую страницу, чтобы загрузить новый интерфейс. При изменении MAC может потребоваться переподключение клиентов для обновления ARP/DNS и IPv6 link-local адреса.
- DNS-обучение не переносит уже открытые TCP/QUIC-соединения в другой туннель. Сторонний DoH/DoT на устройстве и общие CDN-IP сохраняют ограничения доменной маршрутизации. Исправления устраняют обнаруженные лишние операции и ошибки; они не означают гарантированного процента ускорения VPN или устранения всех причин пауз на каждом устройстве.

## [v1.6.16] — 2026-10-01

### Исправлено

- TG WS Proxy загружает доверенные сертификаты Entware из `/opt/etc/ssl`, включая отдельные `.crt` без пакета `ca-bundle`. Обычные WSS-подключения и обновление CF-доменов продолжают проверять сертификат и имя сервера. Хранилище загружается один раз; явно заданные `SSL_CERT_FILE`/`SSL_CERT_DIR` сохраняют своё действие.
- При передаче MTProto через WebSocket границы пакетов определяются по уже расшифрованным данным: удалены лишний третий проход AES и дополнительная копия порции загрузки. Сохраняются все три транспорта, quick-ack, разделённые заголовки, шифрование и счётчики.
- Для новых WebSocket-подключений добавлено повторное использование TLS-сессий и общий предел в четыре одновременные попытки соединения, включая фоновые пулы и клиентов. Проверенные и явно включённые SNI-fronting соединения используют раздельные кэши. Ожидание свободного места ограничено временем и не помечает адрес Telegram как недоступный; работающие потоки не занимают этот лимит.

### Проверено

- Добавлены проверки доверия TLS, отказа при чужом CA/неверном имени/просроченном сертификате, возобновления сессий TLS 1.2/1.3, отмены и перегрузки очереди, а также передачи MTProto с повторным использованием буфера. Эти изменения снижают затраты на установление соединений и загрузку; причину конкретной 100% нагрузки из [issue #14](https://github.com/Omn1z/nfqws2-keenetic-strategy-selector/issues/14) без журнала и измерений на KN-1810 подтвердить нельзя.

## [v1.6.15] — 2026-10-01

### Исправлено

- AdGuard DNS filter применяется к CNAME и IP-адресам в ответах DNS, включая IP-подсказки HTTPS/SVCB. Ранее проверялось только запрошенное имя, поэтому разрешённый домен мог возвращать адрес запрещённого трекера. Проверка охватывает ответы из кэша, учитывает тип записи и сохраняет исключения исходного домена. Посторонние записи ответа не вызывают блокировку.
- Журнал, проверка DNS и счётчики учитывают блокировки ответов; показывается конкретное заблокированное имя или IP. Проверка DNS поддерживает CNAME, HTTPS и SVCB. Подписи счётчиков поясняют, что AdGuard объединяет рекламу и трекеры в одну категорию.
- Повторное обновление неизменившегося фильтра и редактирование собственных правил используют загруженный движок AdGuard, уменьшая затраты памяти и время пересборки. Новые данные по-прежнему проверяются и применяются атомарно; при ошибке сохраняется последний рабочий фильтр.

### Изменено

- В каталоге оставлен только официальный AdGuard DNS filter. Прежние выбранные источники автоматически заменяются на AdGuard; собственные правила, исключения, состояние блокировки и настройки VPN/DNS сохраняются. Пустой выбор остаётся режимом только собственных правил.

## [v1.6.14] — 2026-10-01

### Добавлено

- Блокировка рекламы и трекеров в DNS Server: официальный AdGuard DNS filter, HaGeZi Light/Normal/Pro, OISD small и отдельные списки Block List Project Ads/Tracking. Правила AdGuard обрабатывает официальный движок, включая исключения, шаблоны и модификаторы. Фильтрация включается в панели; существующие установки сохраняют прежнее поведение до её включения.
- Редактируемые рекламные и аналитические домены, узкие шаблоны Netseer и список разрешённых доменов. Блокировка проверяется до кэша и обращения к провайдеру DNS; ответ NXDOMAIN не выдаёт искусственные подтверждения DNSSEC.
- Счётчики заблокированных DNS-запросов: всего, реклама, трекеры и смешанные списки. Журнал и проверка домена показывают источник и сработавшее правило. Счётчики начинаются с запуска DNS-сервера и не означают количество рекламных баннеров.
- Фоновое обновление списков каждые 24 часа и кнопка обновления. Загрузка и bootstrap используют выбранные DNS-маршруты, предпочитая VPN; режим «Только VPN» не переключается на WAN. При ошибке или подозрительно неполной загрузке сохраняется прежний список. Проверены восстановление кэша, отмена устаревших обновлений и применение исключений без повторной загрузки.

## [v1.6.13] — 2026-10-01

### Добавлено

- Режим DNS «Только VPN (AWG/WARP)»: запросы к DoH-провайдерам, bootstrap и фоновые проверки используют только выбранные VPN-подключения. При недоступном туннеле запросы без кэша получают SERVFAIL, без перехода на NFQWS или прямой канал. Смена режима очищает кэш; сохранение настроек из старой вкладки не сбрасывает выбранный режим. Для запуска DNS в этом режиме не нужны правила NFQUEUE.
- В DNS-панели и README добавлена инструкция Keenetic для перенаправления встроенного DNS на локальный UDP/TCP-порт, с пояснением несовместимости этого адреса с настройками DoT/DoH и влияния других DNS-серверов роутера.

### Исправлено

- Таймаут команд DNS-маршрутизации завершает всю группу процессов и ограничивает ожидание вывода дочерних процессов. Фоновая проверка восстанавливает также правила доступа к локальному DNS-порту.

## [v1.6.12] — 2026-09-23

### Исправлено

- Исправлена несовместимость AWG firewall hook с Keenetic, где `iptables` принимает `-w`, но отвечает `Bad argument '5'` на `-w 5`. Генерируемые правила и очистка больше не передают числовой аргумент; ожидание команд, запущенных панелью, по-прежнему ограничено таймаутом Go и завершением всей группы процессов.

## [v1.6.11] — 2026-09-23

### Исправлено

- Сохранение правил AWG2 больше не запускает двойную полную очистку маршрутов. Все 64 служебных слота по-прежнему очищаются без удаления чужих правил Keenetic, но команда выполняется восемью группами вместо 192 отдельных запусков shell.
- Применение больших списков `geosite:`/`list:` разрешает домены параллельно с ограничением в 32 запроса. Ожидание блокировки `iptables` ограничено пятью секундами, а таймаут shell-команды завершает и её дочерние процессы.
- Интерфейс блокирует повторное сохранение правил на время запроса и сообщает, если ответ на `/api/awg2/routing/rules` не пришёл за три минуты. После такого сообщения состояние правил следует проверить перед повторной отправкой.

## [v1.6.10] — 2026-09-23

### Исправлено

- Установка движка AmneziaWG на роутере теперь использует `wget` как запасной способ скачивания архива и его контрольной суммы, если HTTPS-запрос панели к GitHub зависает или обрывается. На Keenetic/Entware рабочий `wget` пробуется первым. Архив по-прежнему проверяется по SHA-256 до замены движка.

## [v1.6.9] — 2026-09-23

### Исправлено

- Установка и обновление на старом Keenetic/Entware продолжаются через `wget`, если `curl` падает с `Segmentation fault` или возвращает ошибку. Незавершённые загрузки удаляются перед повторной попыткой; рабочий бинарник панели не заменяется неполным файлом.

## [v1.6.8] — 2026-09-22

### Исправлено

- **NFQUEUE Bypass на OpenWrt 25.12+.** Единый установщик и установка NFQWS2 из панели доустанавливают модули NFQUEUE и явно выбирают `iptables-nft`/`ip6tables-nft`: `apk` на чистом роутере не всегда может выбрать их через виртуальные имена `iptables`/`ip6tables`. При ручном применении bypass теперь сначала создаются цепочки и для IPv6, если он включён.

## [v1.6.7] — 2026-09-22

### Исправлено

- **NFQUEUE Bypass на Keenetic.** Длинный список доменов больше не оставляет трафик в NFQUEUE на минуты: панель параллельно разрешает домены, сохраняет IP-кэш и загружает правила одной операцией `iptables-restore`. Ускоренный hook восстанавливает обход после перезапуска NFQWS2 и пересборки firewall, не вызывая медленный штатный helper. Его файл и пользовательские списки сохраняются.
- При сохранении bypass-списка правила применяются сразу; ошибка применения показывается отдельно от успешного сохранения. После обновления панели уже настроенный обход автоматически восстанавливается при запуске.

## [v1.6.6] — 2026-09-22

### Добавлено

- **Fallback Connection List для AWG-маршрутизации.** Для каждого правила можно задать основной и упорядоченный список резервных туннелей. При потере handshake выбирается первое доступное соединение с сохранением killswitch, а после восстановления основной туннель автоматически возвращает приоритет. Резервные подключения активируются для маршрутизации даже без собственных списков правил.

## [v1.6.5] — 2026-09-21

### Изменено

- Команды установки, обновления и удаления используют постоянные ссылки `/releases/latest/download/`. Скрипты автоматически включаются в каждый релиз, поэтому номер версии в инструкции больше не нужно менять вручную.
- Платформенные пути вынесены в единый быстрый резолвер: OpenWrt 25+ использует `/etc` и `/usr`, Entware — `/opt`, а старые AWG-активы подхватываются при миграции без повторных проверок файловой системы в каждом сервисе.
- `update.sh` делегирует установку единому `install.sh`; после обновления NFQWS2 bypass повторно подключается к цепочкам, включая перезапуск upstream init-скрипта.

## [v1.6.4] — 2026-09-21

### OpenWrt 25+

- **OpenWrt 25+ и единая установка.** `install.sh` определяет `apk`/`opkg`, устанавливает доступные kernel/userspace зависимости, добавляет подписанный feed `nfqws2-keenetic`, ставит NFQWS2 и регистрирует панель через `procd`. Для старого OpenWrt 25 APK-пакета панель сама создаёт отсутствующий `nfqws-bypass.sh`, сохраняет bypass после `fw4 reload` и исправляет ошибку QUIC-шаблона без `blob`.
- **NFQUEUE Bypass.** Bypass-правила используют отдельную mangle-цепочку с `ACCEPT`, поэтому выбранные домены/IP действительно обходят NFQUEUE. Скрипт самовосстанавливается на чистой установке и корректно переживает перезапуск NFQWS2.
- **AWG на OpenWrt.** Пути userspace-движка и профилей выбираются для `/usr` и `/etc`, с сохранением работающих старых `/opt`-путей при миграции. Статус imported/WARP учитывает живой UAPI handshake, а маршруты и fw4 include восстанавливаются после перезагрузки firewall.
- **TG WS Proxy v1.10.4.** Сетевой компонент синхронизирован с Flowseal `70b982da2ca75637b61f281170e4ed57df763db8`: обычные WSS-соединения проверяют TLS-сертификат, а для CF/Worker добавлен опциональный plain WebSocket на порту 80 (`disable_secure`).

## [v1.6.3] — 2026-09-14

### Безопасность

- **Обновлены библиотеки панели и сборки интерфейса.** Go переведён на 1.26.8, `x/crypto` — на 0.57.0, `x/mod` — на 0.41.0, `x/net` — на 0.59.0; обновлены DNS-библиотека и связанные зависимости. В сборке интерфейса устранены пять уязвимых зависимостей: esbuild, nanoid, PostCSS, Browserslist и baseline-browser-mapping. Учтён [PR #10](https://github.com/Omn1z/nfqws2-keenetic-strategy-selector/pull/10) от [@PezhmanZandi](https://github.com/PezhmanZandi); версии подняты до более свежих исправленных выпусков.
- **Пересобран движок AmneziaWG 3.1.** Исправленные Go и сетевые библиотеки используются в сборках для роутера и при установке userspace-движка на VPS. Версия протокола, ключи и формат конфигураций сохранены. Панель распознаёт старую сборку AWG с прежними зависимостями и предлагает её обновить.
- **Проверки перед публикацией.** Релиз проходит `govulncheck` для Linux-кода панели и отдельных сборок движка AWG на всех четырёх архитектурах, а также `npm audit` для зависимостей интерфейса. Это помогает выявлять новые известные уязвимости до выпуска обновления.

После обновления панели откройте **AmneziaWG → Маршрутизация → Обновить движок**, если используете AWG или WARP. Обновление панели само по себе не заменяет отдельно установленный VPN-движок. Для userspace-движка на своём VPS выполните переразвёртывание сервера из панели; импортированные подключения управляются их владельцем.

## [v1.6.2] — 2026-09-14

### Исправлено

- **Сохранение политик доступа Keenetic.** При запуске и остановке панели, а также при обновлении маршрутизации AWG очистка могла удалить системные правила с теми же приоритетами. Из-за этого VPN в политиках Keenetic и HydraRoute переставал передавать трафик, хотя сам туннель оставался подключённым. Ошибка могла проявляться даже без использования AWG в панели. Теперь удаление ограничено меткой, маской и таблицей собственных правил AWG; системные политики сохраняются. Принят [PR #13](https://github.com/Omn1z/nfqws2-keenetic-strategy-selector/pull/13) от [@kopyshok](https://github.com/kopyshok), добавлены регрессионные проверки.

Если предыдущая версия уже удалила системные правила — в том числе при своей остановке во время обновления — после установки v1.6.2 один раз перезагрузите роутер, чтобы Keenetic создал их заново.

## [v1.6.1] — 2026-09-10

### Добавлено

- **Переключатели методов в планировщике DNS.** Любую пару «DoH-сервер + маршрут» можно отключить прямо в таблице — например, оставить NextDNS через WARP/AWG, выключив только NFQWS. Настройка действует для этой пары во всех доменных пулах и сохраняется после перезапуска. Выключенные варианты остаются видны для повторного включения, но не участвуют в запросах и фоновых замерах. Изменение применяется без перезапуска DNS и сброса его статистики.

### Изменено

- **Команды установки, обновления и удаления используют `wget` вместо `curl`.** Для запуска скриптов из README больше не требуется отдельно устанавливать `curl`. Принят [PR #9](https://github.com/Omn1z/nfqws2-keenetic-strategy-selector/pull/9) от [@lexmosolov](https://github.com/lexmosolov); ссылки на скрипты обновлены до v1.6.1.

## [v1.6.0] — 2026-09-09

Добавлен **DNS Server** — единый DNS-сервис на роутере, который определяет IP-адреса
сайтов через несколько DNS-провайдеров и доступных маршрутов. Можно назначить отдельный
DNS для группы доменов, а выбор быстрого и надёжного пути доверить планировщику.
Сервис выключен по умолчанию и включается в панели.

### Добавлено

- **Несколько DNS-серверов в одном пуле.** До восьми DoH-серверов (DNS-over-HTTPS) можно добавить вручную или выбрать из готового списка. Сервис обращается к нескольким вариантам параллельно: первый корректный ответ сразу возвращается устройству, остальные попытки отменяются. Зависший провайдер не заставляет ждать, если другой уже ответил.
- **Свой DNS для нужных сайтов.** Один DoH-сервер или целый пул можно назначить домену либо группе доменов, включая поддомены. Например, использовать специальный DNS для Claude и Grok, а остальные сайты обслуживать через общий пул. Списки доменов можно вставлять по строкам или через запятую; повторы удаляются автоматически.
- **DNS через NFQWS, WARP и AWG.** Запросы могут проходить через NFQWS и VPN-туннели AmneziaWG, включая Cloudflare WARP. Режим «Авто» использует доступные AWG-подключения; также можно выбрать конкретный туннель или оставить только NFQWS. Несколько путей помогают получить ответ, когда отдельный DNS или маршрут недоступен.
- **Адаптивный планировщик маршрутов.** Для каждой пары «DNS-сервер + маршрут» учитываются задержка, успешные ответы и ошибки. Быстрые и надёжные варианты получают приоритет, а остальные регулярно перепроверяются в фоне и могут вернуться в лидеры. Отмена после ответа другого сервера не считается ошибкой. В панели видны очередь, оценки и результаты проверок — для общего пула или выбранного домена.
- **fast-dns.** IP-адреса самих DoH-серверов заранее кэшируются и обновляются раз в час, чтобы не искать их заново перед запросами. Настройка включена по умолчанию; вручную заданные IP имеют приоритет.
- **Кэш DNS с настройкой времени хранения.** Повторные запросы обслуживаются из памяти. Максимальное время хранения настраивается от 1 секунды до суток, по умолчанию — 1 час, с учётом TTL ответа провайдера. Кэш можно очистить кнопкой без перезапуска сервиса.
- **Статистика и консоль DNS.** Запросы, задержки, ошибки и использование кэша показаны в начале страницы DNS Server и отдельным блоком на Dashboard. Включаемый журнал хранит до 128 КиБ в памяти и автоматически удаляет старые записи. Отмены сгруппированы компактно, а подробности ошибок доступны для диагностики; есть пауза просмотра и очистка.
- **Порты в настройках системы.** Порты DNS Server и веб-панели можно менять из раздела «Система» с проверкой доступности. Локальный DNS работает по UDP/TCP, по умолчанию на порту `5355`; обращения к внешним DoH-серверам идут по HTTPS с проверкой сертификата.

### Исправлено

- Выключенный DNS-сервер показывает нейтральное состояние маршрута NFQWS вместо вводящей в заблуждение надписи «недоступен».
- Панель со сборкой новой версии больше не предлагает старый релиз как обновление; переход с предварительной сборки на стабильную версию того же номера сохранён.

### Сборка

- Минимальная версия Go — 1.25.0; CI использует 1.25.7. Для DNS закреплена библиотека `miekg/dns v1.1.72`; лицензии сторонних компонентов включены в комплект релиза.

## [v1.5.0] — 2026-09-09

Поддержка AmneziaWG 3.1, автоматическое восстановление VPN-туннелей и синхронизация
Telegram-прокси с Flowseal TG WS Proxy v1.10.2.

### Добавлено
- **TG WS Proxy v1.10.2.** Сетевой Go-компонент синхронизирован с Flowseal `f200e33`: несколько CF/Worker-доменов с миграцией старых настроек, отдельный пул CF Worker, опциональный резервный SNI, тестовые DC и ежечасное обновление встроенного списка CF-доменов. В панели видны версия upstream и новая статистика. SNI fronting по умолчанию выключен: некоторые фронты принимают WebSocket без передачи MTProto.
- **AmneziaWG 3.1.** Закреплены официальные движок `v3.1.20260828` и VPS-утилиты `v3.1.20260812`; добавлены HeaderProtectionKey, RandomTrailers, ContentPaddingAddition и диапазоны таймеров в конфиги, UAPI, импорт и экспорт.
- **Обфускация при развёртывании VPS.** Новые профили используют AWG 3.1; переключатель обфускации позволяет включать маскировку или обычный формат WireGuard с сохранением шифрования. Старые подключения переводятся явно через сохранение и развёртывание; остальные клиенты требуют нового импорта конфигов.
- **Обновление установленного движка.** Панель определяет реальную версию по метаданным Go, проверяет совместимость, архитектуру и обязательную SHA256 перед заменой; добавлена сборка движка из Windows.
- **Полный комплект релиза.** Панель и AWG-движок для четырёх архитектур публикуются вместе после успешной сборки и проверок, с changelog, контрольными суммами и лицензиями upstream. Сборка интерфейса использует зависимости из lock-файла.

### Исправлено
- **TG WS Proxy: обрывы и зависания.** Восстановление слушающего порта, ротация и повторное заполнение пула с ограниченной паузой, IP/DC cooldown после ошибок, WebSocket-фрагментация с лимитами размера. CF Worker получает поток без задержки на сборку MTProto-пакета; завершение соединений и чтение PROXY-заголовка ограничены временем. Домены резервных узлов маскируются в логах.
- **TG WS Proxy: запуск и устаревшие соединения.** Автозапуск происходит после восстановления маршрутов и firewall. Фоновый прогрев ограничен четырьмя одновременными подключениями; перед выдачей сокета из обычного или CF Worker пула проверяется, не закрыл ли его сервер. Проверка сохраняет буфер и работоспособность TLS-соединения.
- **Зависшие хендшейки и неудачный автозапуск.** Проверяются все включённые туннели, выполняется keepalive-проба и повторное подключение с ограниченной паузой без ограничения числа попыток. WARP повторно подбирает endpoint. В панели отображаются восстановление, причина и следующая попытка.
- **Управление состоянием туннелей.** Выключение, удаление и остановка панели отменяют текущую попытку; обновление маршрутизации больше не включает выключенный клиент. Восстановление одного туннеля сохраняет DNS-прокси и выученные IP других подключений.
- **Неудачное развёртывание нового формата.** До успешного применения на VPS локальный клиент и экспорт используют последнюю применённую конфигурацию; ожидающие развёртывания изменения сохраняются отдельно и переживают перезапуск.
- **Команды установки и обновления в README.** Ссылки на отсутствующую ветку `master` заменены ссылками на тег релиза.

### Обновление существующих установок

- Обновление панели само по себе не переводит действующие VPS на новый формат. Сначала обновите движок в разделе AmneziaWG, затем при необходимости выберите **«Перейти на AWG 3.1» → «Сохранить и развернуть»**.
- После успешного перевода VPS заново импортируйте конфиги на остальных клиентских устройствах. Эти клиенты должны поддерживать AWG 3.1. WARP и импортированные подключения сохраняют формат своего сервера.
- TG WS Proxy сохраняет секрет, порт, DC-редиректы и существующие CF-домены. Старые одиночные домены автоматически преобразуются в списки. Резервный SNI по умолчанию выключен и включается отдельно при необходимости.

### Проверено

- Тесты Go и `go vet`, проверка TypeScript и сборка интерфейса; сборки панели и AWG-движка для Linux `arm64`, `armv7`, `mipsle`, `mips`.
- На Keenetic ARM64: восстановление AWG после остановки процесса и потери связи, тесты TG WS Proxy, включая TLS 1.2/1.3 и закрытые соединения в пуле, реальные ответы Telegram через WSS и CF Worker.

## [v1.4.2] — 2026-06-29
### Добавлено
- **Диагностика запуска sandbox-движка.** При ошибке старта стратегии результат прогона теперь несёт `engine_log`: точную команду запуска, код выхода, stdout/stderr nfqws2 и хвост syslog по `nfqws`; в UI это раскрывается блоком «лог движка».
- **`router-ssh`: вспомогательная CLI-утилита для диагностики Keenetic.** Добавлены команды `exec`, `upload`, `download` и `diagnose` с быстрыми срезами по acceleration sysctl, AWG-интерфейсам, routing, iptables, conntrack и процессам.

### Исправлено
- **Sandbox больше не запускает nfqws2 с опечаткой `--writeable`.** Тестовый движок теперь получает корректный `--writable=...`, поэтому ручной и автоматический прогон стратегий не падают сразу на старте из-за неизвестного флага.
- **Готовность sandbox определяется по привязанной NFQUEUE, а не по строке лога.** Проверка читает `/proc/net/netfilter/nfnetlink_queue`, снимает `--daemon`/`-D` из базовых аргументов и сразу показывает ранний выход процесса; это убирает ложные `nfqws start timeout` с пустым логом.

## [v1.4.1b] — 2026-06-26
### Добавлено
- **AWG2: замер скорости на карточке сервера.** На карточках подключений появилась кнопка «Замер», открывающая модальное окно с тестом выбранного `awgN`; результат можно смотреть в Мбит/с или МБ/с.

### Исправлено
- **AWG2: `awg0` больше не теряет NAT/FORWARD/MSS в multi-routing.** Multi-policy теперь держит shared firewall-правила для всех активных туннелей, даже если текущий набор правил маршрутизации в основном использует другой туннель.
- **AWG2/Keenetic: выключение NAT/PPE accelerator для policy-routed AWG.** При активной AWG-маршрутизации панель отключает `ppe hardware/software`, fastnat/fastroute/fastnat_xfrm/fastpath_esp и swnat, чтобы LAN-трафик через `awg0` не уходил в сломанный fast-path.
- **AWG2: MTU 1420 снова основной профиль для self-hosted AWG.** Legacy routing MTU больше не откатывает профиль на 1280, а изменение MTU живого подключения сразу переподнимает интерфейс и пересобирает hook/MSS.
- **AWG2 speedtest: тест привязывается к выбранному интерфейсу.** Серверный замер теперь принимает `iface`, поэтому модалка на карточке проверяет именно тот туннель, на котором нажата кнопка.

## [v1.4.1a] — 2026-06-23
### Исправлено
- **AWG2 multi-routing: доменные правила применяются сразу.** После сохранения зон multi-policy обновляет `AWG2_MULTI`/`awgm_*` синхронно, а DNS-прокси для multi-режима учит IP до отдачи ответа клиенту, чтобы новый сайт начинал маршрутизироваться без нескольких долгих первых открытий.
- **AWG2/Tarkov: shared Cloudflare/BYOIP адреса больше не затягивают чужие сервисы в туннель.** `8.47.69.0/24` и `8.6.112.0/24` исключены из статического resolve и DNS-learning для доменных multi-правил, поэтому `launcher.escapefromtarkov.com` не получает Cloudflare challenge HTML вместо JSON из-за соседних доменов на том же edge.
- **AWG2 Trace: возвращена старая трассировка без Flow.** Фоновый conntrack flow collector больше не запускается, а фильтр трассировки снова показывает только `DNS` и `SNI`.

## [v1.4.1] — 2026-06-23
### Добавлено
- **AWG2 Trace: реальные flow-события из conntrack.** Трассировка больше не зависит только от DNS/SNI runtime и показывает TCP/UDP/QUIC/ICMP соединения, порты, state/event, bytes/reply_bytes, matched rule и tunnel iface.
- **AWG2 Trace: host-аннотации для IP-only flow.** DNS/SNI события подпитывают IP→host cache, а для encrypted-DNS/QUIC сценариев flow trace добирает PTR, поэтому `yandex.ru`/`ya.ru` снова ищутся по имени.

### Изменено
- **AWG2 Trace UI: мультиселект типов.** Фильтр «Тип» теперь позволяет включать любую комбинацию `DNS`, `SNI`, `Flow`; шумный `Flow` можно отключить, оставив только DNS/SNI.

### Исправлено
- **AWG2 multi-routing: трафик туннеля не уходит дальше в NFQUEUE.** `AWG2_MULTI` теперь ставится первым, а matched tunnel-пакеты после `MARK` завершаются `ACCEPT`, что убирает лишнюю обработку NFQWS и снижает задержки upload/Telegram.
- **AWG2: очистка legacy routing runtime перед multi-policy.** Старые `AWG2_MARK` hooks и runtime DNS/SNI-процессы больше не мешают новому multi-policy режиму.

## [v1.4.0] — 2026-06-22
### Добавлено
- **AWG2: WARP-профили из панели.** Добавлено создание WARP-сервера, авто-подбор рабочего Cloudflare endpoint и проверка текущего endpoint перед полным перебором.
- **AWG2: несколько туннелей и правила маршрутизации.** Добавлены per-tunnel правила, восстановление multi-routing после рестарта и очистка старых shared `iptables` правил без накопления дублей.
- **NFQWS2: отдельные списки NFQUEUE Bypass.** Вкладка «Списки NFQUEUE Bypass» управляет `nfqueue_bypass_domains.list` и `nfqueue_bypass_ips.list`; применение пересобирает IPv4-цепочки nfqws2 и накладывает `RETURN` до `NFQUEUE`.

### Изменено
- **AWG2 UI: имя сервера редактируется нажатием по имени.** Отдельная кнопка переименования убрана.
- **AWG2 UI: MTU вынесен в общие параметры интерфейса.** Настройка доступна для всех профилей, а imported-профили больше не показывают лишнюю карточку настроек туннеля.
- **Telegram fallback: поддержка tunnel backend.** Выбор фолбэка больше не ограничен только AWG2-идентификаторами.

### Исправлено
- **REG.RU при включенном NFQWS.** `reg.ru`, `login.reg.ru`, `img.reg.ru` и соседние REG.RU-сети можно вынести в bypass до NFQUEUE, чтобы browser preflight/QUIC/TLS не зависали и не ловили `ERR_CONNECTION_RESET`.
- **AWG2: route cleanup.** Legacy `AWG2_MARK`/`AWG2_MARK6` hooks и multi-policy правила теперь удаляются циклом, чтобы старые правила не ломали новый маршрут.

## [v1.3.19] — 2026-06-22
### Исправлено
- **AWG2: `iptables-restore ... failed` больше не ломает full-routing.** Критичная MARK-цепочка теперь устанавливается отдельно от optional `TCPMSS`/`MASQUERADE`/`FORWARD`/comment-правил; если `iptables-restore` на Keenetic не принимает restore-документ, hook применяет тот же mangle-набор обычными `iptables` командами. Это возвращает маркировку LAN-трафика в режиме «весь трафик через VPN».

## [v1.3.18] — 2026-06-22
### Исправлено
- **AWG2: UAPI после merge #3 снова одноразовый.** Откатан persistent UAPI-сокет: каждый `set=1`/`get=1` теперь, как до `v1.3.14`, открывает отдельное unix-соединение, делает `CloseWrite()` после запроса и читает ответ до закрытия. Это возвращает совместимость с `amneziawg-go`, где half-close нужен как конец UAPI-запроса.

## [v1.3.17] — 2026-06-22
### Исправлено
- **AWG2: маршрутизация в stale `awg0`.** Применение и live-refresh маршрутизации теперь проверяют живой UAPI с настроенным endpoint, а не только наличие интерфейса `awg0`; если интерфейс остался без рабочего клиента, панель пересоздаёт туннель перед установкой правил.
- **AWG2: сброс старого UAPI-соединения при пересоздании клиента.** При остановке `awg0` закрывается persistent UAPI-сокет, чтобы следующий статус или подъём туннеля не использовал соединение к уже удалённому процессу.

## [v1.3.16] — 2026-06-22
### Исправлено
- **AWG2: `ip endpoint route ... Network is unreachable`.** Выбор default-маршрута теперь разбирает вывод `ip route show default` построчно, чтобы gateway и interface не склеивались из разных маршрутов (`via 192.168.0.1` + `dev nwg1`).
- **AWG2: endpoint pin снова best-effort.** Неудачная попытка закрепить host-route до VPN endpoint больше не блокирует применение маршрутизации; критичными остаются только маршрут в table 998 и `ip rule add`.

## [v1.3.15] — 2026-06-22
### Исправлено
- **AWG2: `ip route/rule batch: exit status 1` при применении маршрутизации.** Удаление старого `ip rule` больше не выполняется внутри проверяемого `ip -batch`: на первом применении правило ожидаемо отсутствует, а `iproute2` всё равно завершает batch с кодом 1. Критичные `route replace` и `rule add` по-прежнему проверяются.
- **Диагностика route/rule ошибок.** Если `ip` всё же падает, панель теперь показывает stderr команды, а не только `exit status 1`.

## [v1.3.14] — 2026-06-22
### Добавлено
- **AWG2: first-match-wins split-routing.** Правила маршрутизации теперь применяются в порядке таблицы, с отдельными include/exclude-зонами, source-bound правилами для устройств и более предсказуемой логикой выбора маршрута.
- **AWG2: трассировка и тест скорости туннеля.** Добавлены per-flow trace, настройка `trace_mode` и отдельная карточка speedtest для проверки доступности и пропускной способности активного туннеля.
- **Бэкап/восстановление конфигурации.** Добавлены REST-эндпоинты и шифрованный архив состояния панели с проверкой целостности.

### Изменено
- **DNS-прокси, netmon, dashboard и логи.** Обновлены прозрачный DNS-прокси AWG2, таблица логов в стиле Pi-hole, системная панель, hostname-карты, IPv6/NDP и сбор устройств по MAC.
- **Pi-hole v6 и системные интеграции.** Расширены сервис Pi-hole, REST API новых функций и интеграция с основным приложением.

### Исправлено
- **Backup restore на Windows/dev-среде.** Восстановление архивов теперь корректно обрабатывает абсолютные пути с volume name, поэтому round-trip тест проходит и на Windows, и на POSIX.
- **Качество релизного дерева.** Убраны лишние пустые строки в конце Go-файлов, из-за которых `git diff --check` предупреждал после merge PR #3.

## [v1.3.13] — 2026-06-21
### Исправлено
- **AWG2: авто-подъём туннеля для маршрутизации.** Если при применении или live-refresh зон `awg0` не поднят, панель теперь автоматически создаёт/проверяет router peer, поднимает локальный AWG-клиент и продолжает применять routing вместо ошибки «сначала поднять туннель».
- **AWG2: восстановление зон после deploy/restart/перевключения.** После redeploy активного сервера, перезапуска панели или повторного включения AWG-сервера подтверждённые зоны и firewall/ipset/routing hook восстанавливаются автоматически, без ручного «Сохранить зоны».

## [v1.3.12] — 2026-06-21
### Исправлено
- **AWG2: QR-коды для клиентов AmneziaVPN.** `.vpn` теперь генерируется в совместимой с Amnezia форме (`defaultContainer`, `container`, `last_config`, `isThirdPartyConfig`), а QR для Amnezia получает payload без `vpn://`, как ожидает мобильный сканер.
- **AWG2: QR для `.conf` больше не падает на AWG-конфигах.** Текст и скачивание остаются настоящим `.conf`, но QR для AWG `.conf` кодируется через Amnezia payload, чтобы приложение не ловило ErrorCode 900.
- **UI: размеры диалоговых окон.** Базовые модалки получили адаптивные размеры, отдельную нижнюю панель действий, вертикальный скролл без горизонтального overflow и защиту от распирающих полей/кнопок.

## [v1.3.11] — 2026-06-21
### Добавлено
- **AWG2: роутер-пир создаётся автоматически.** Новый и старый self-hosted AWG2 сервер теперь сам получает системный пир «Этот роутер», поэтому для поднятия туннеля больше не нужно вручную идти во вкладку клиентов и отмечать Keenetic как router peer.
- **AWG2: клиенты прямо на карточке сервера.** Внешних клиентов можно добавлять из карточки сервера, а затем экспортировать в `.conf` или AmneziaVPN `.vpn`/`vpn://`, показать QR-код, скачать файл или скопировать конфиг.

### Изменено
- **AWG2 UI: VPS/SSH/сеть/обфускация спрятаны в тонкие настройки.** Основной экран оставляет только адрес VPS, SSH-доступ, обновление пароля и кнопку deploy; низкоуровневые параметры раскрываются вручную, когда нужен кастом.
- **AWG2 UI: отдельная вкладка «Клиенты» убрана.** Клиентские действия теперь находятся там, где выбирается конкретный сервер.

## [v1.3.10] — 2026-06-21
### Добавлено
- **AWG2: карточки серверов стали рабочими панелями.** На карточке видно состояние профиля, SSH/VPS-статус, состояние локального туннеля, последний handshake/трафик, есть переключатель включения профиля и кнопка развернуть/переразвернуть конкретный сервер.
- **AWG2: массовое переразвертывание.** Серверы можно выделить чекбоксами и отправить выбранные VPS-профили на последовательный redeploy с прогрессом.
- **AWG2: импорт существующих VPN-профилей.** Добавлен импорт AmneziaVPN `vpn://`/`.vpn`, AmneziaWG `.conf` и plain WireGuard `.conf`; imported-профили не деплоятся по SSH, а используются только для подключения роутера как клиента.

### Изменено
- **NFQWS2/AWG watchdog по умолчанию выключен.** Режим `off` теперь означает “не управлять NFQWS2”, а не “остановить сервис”; Telegram AWG2-фолбэк для DC1/3/5 также стартует с `off`, чтобы трафик не уходил в VPN без явного выбора пользователя.
- **AWG2: imported WireGuard не получает AWG-obfuscation.** Если в imported `.conf` нет Jc/Jmin/Jmax/S/H/I параметров, роутер применяет профиль как обычный WireGuard based туннель.

## [v1.3.9] — 2026-06-21
### Исправлено
- **NFQWS2: автоматика больше не гасит сервис при рабочем AWG.** Режим по умолчанию возвращён к `всегда вкл`, старые сохранения `auto` мигрируют в `on`, а `auto` теперь только поднимает NFQWS2 при проблемах с AWG и не выключает его обратно.
- **Навигация: дубли раздела «Сервисы».** Pi-hole и ARP Spoofing объединены в один общий блок сервисов.

## [v1.3.8] — 2026-06-20
### Добавлено
- **Dashboard: системная панель.** Добавлены CPU/RAM/temp/uptime/load, топ процессов и топ LAN-устройств по трафику с hostname из dnsmasq leases.
- **GeoSite/GeoIP: автообновление.** Панель умеет автоматически обновлять geosite.dat/geoip.dat, показывать статус и запускать обновление вручную.
- **AWG2: source-zones и xray-префиксы.** Зоны поддерживают `domain:`, `full:`, `geosite:`, `geoip:`, `regexp:`, `keyword:`, `list:` и per-device `source_ips`; добавлен импорт AmneziaWG `.conf`.
- **Pi-hole: интеграция v6.** Добавлена вкладка Pi-hole с docker-контейнером и DNS-цепочкой LAN → Pi-hole → AWG2 proxy → ndnproxy.
- **NFQWS2: автоматизация.** Добавлены watchdog, auto-pick и более надёжный stop/start для nfqws2.

### Исправлено
- **AWG2: handshake S3/S4.** При пустых S3/S4 клиент больше не отправляет `s3=0/s4=0`, чтобы не ломать auth-tag.
- **Самообновление панели через UI.** Кнопка обновления больше не держит браузерный `POST /api/update` до конца скачивания: backend запускает обновление в фоне и отдаёт статус через `/api/update/status`, а UI сразу показывает прогресс и ошибку, если скачивание/замена не удались.

## [v1.3.7] — 2026-06-20
### Исправлено
- **ARP Spoofing: клиенты после перезагрузки.** Пока сервис включен, роутер периодически переотправляет gratuitous ARP на AUTO bridge-интерфейсах, чтобы перезагруженные или переподключившиеся компьютеры снова получали подмененный MAC шлюза без ручного выключения/включения функции; старые сохранения со списком Wi-Fi slave-интерфейсов автоматически мигрируют в AUTO.

## [v1.3.6] — 2026-06-20
### Добавлено
- **Сервисы: ARP Spoofing.** Добавлена вкладка для подмены MAC-адреса роутера в ARP-ответах LAN/Wi-Fi клиентов: можно выбрать популярного Wi-Fi/CPE-вендора, сгенерировать MAC по OUI или задать MAC/prefix вручную.
- **База OUI популярных роутеров.** Встроены пресеты Iskratel, Rostelecom CPE, Zyxel, Huawei, ASUS, Xiaomi, TP-Link, D-Link, ZTE, Sagemcom, Sercomm и NETGEAR; кастомный prefix по-прежнему можно ввести вручную.

### Исправлено
- **ARP Spoofing: режим AUTO для интерфейсов.** Ручной выбор интерфейсов убран из UI; сервис автоматически применяет MAC к LAN bridge-интерфейсам (`br0`, `br2` и т.п.), а Wi-Fi slave-интерфейсы (`ra*`) с master bridge сводит к соответствующему bridge.
- **ARP Spoofing: быстрый refresh ARP-кеша клиентов.** После применения сервис отправляет gratuitous ARP (`arping -U/-A`), чтобы клиенты быстрее увидели новый MAC шлюза без переподключения.
- **ARP Spoofing: корректный откат.** При выключении сервиса исходные MAC-адреса bridge-интерфейсов возвращаются из сохранённого состояния.

## [v0.13.5] — 2026-06-14
### Исправлено
- **AWG2: состояние маршрутизации теперь закрепляется сразу после успешного применения.** Если браузер не успел отправить отдельное подтверждение, панель больше не теряет `routing.active` после перезапуска; зоны и режим остаются в конфиге и снова применяются при поднятии туннеля.
- **AWG2: рестарт VPS больше не оставляет туннель без NAT/FORWARD.** Redeploy и live-sync пиров повторно включают `ip_forward`, MASQUERADE и FORWARD-правила на AWG-сервере; `PostUp` стал идемпотентным, поэтому handshake без интернета после рестарта сервера не должен повторяться.
- **AWG2 UI: вкладка маршрутизации синхронизируется с активным сервером без затирания ввода.** Polling больше не держит stale-форму после рестарта/смены сервера, а пустые списки зон сохраняются как `[]`, не `null`.

## [v0.13.4] — 2026-06-14
### Добавлено
- **AWG2: несколько серверов в панели.** Вкладка AWG2 теперь хранит список серверов, позволяет добавить новый VPS-профиль, выбрать активный сервер и удалить ненужный. Старый одиночный `awg.json` автоматически мигрирует в новый формат без потери ключей, пиров и настроек маршрутизации.

### Исправлено
- **AWG2: redeploy после переустановки VPS.** Для SSH TOFU-ключа хоста появилась кнопка сброса: если сервер переустановлен и host key изменился при том же IP, можно сбросить pin, сохранить настройки и снова развернуть AWG2.

## [v0.13.3] — 2026-06-06
### Исправлено
- **Самообновление: download стал устойчивее к сбросам GitHub/CDN.** Загрузка релизного бинаря теперь выполняется с повторными попытками, докачкой через HTTP Range после обрыва и fallback на `releases/latest/download`, чтобы ошибки вида `read: connection reset by peer` не валили обновление с первой сетевой помехи.

## [v0.13.2] — 2026-06-06
### Добавлено
- **Сервисы: Port Forwarding.** Добавлена вкладка «Port Forwarding» с готовыми игровыми пресетами для Call Of Duty Black Ops 7/6, Modern Warfare 2023/2022/2019, Vanguard и Delta Force. Пользователь выбирает устройство из списка активных LAN-клиентов, платформу/профиль пресета, а панель сохраняет правило и применяет DNAT/FORWARD через `netfilter.d` hook, чтобы проброс переживал пересборку firewall Keenetic.

### Исправлено
- **AWG2 SNI/CDN: общие Cloudflare IP больше не “приклеивают” весь CDN к VPN-списку.** SNI-обучение и DNS-добавление теперь пропускают адреса из публичных Cloudflare ranges: если в VPN-списке есть один сайт за Cloudflare, посещение другого сайта на общем Cloudflare IP больше не уводит его в туннель по старому кэшированному адресу.

## [v0.13.1] — 2026-06-01
### Добавлено
- **Дашборд: карточки AWG2-туннелей.** На главной по каждому VPN-соединению AWG2 видно состояние (подключён / хендшейк устарел / не в сети / выключен), переданный трафик (↓/↑ всего и скорость «сейчас»), время последнего хендшейка, MTU и адрес в туннеле. Свёрстано списком — несколько серверов AWG2 отобразятся единообразно.

## [v0.13.0] — 2026-06-01
### Добавлено
- **AWG2: SNI-маршрутизация — маршрутизация по имени сайта из TLS-рукопожатия** (тумблер «SNI-маршрутизация (CDN + DoH)» во вкладке «Маршрутизация»). Пассивный сниффер (AF_PACKET на LAN-мостах, без внешних зависимостей) читает имя сайта (SNI) прямо из ClientHello — это **не зависит от DNS** устройства (работает при DoH/DoT) и от плавающих/общих IP за CDN (Cloudflare, Akamai и т.п.): совпавший с зоной «Включить» домен заводится в туннель по тому IP, к которому **реально подключилось устройство**, на ~1 час (набор `awg2_sni` с таймаутом). Только чтение — соединение никогда не рвётся; первый коннект к новому адресу ещё идёт напрямую (по нему и учимся), дальше — через VPN. Парсер SNI переиспользован из `tlsblob`. Дополняет маршрутизацию по доменам (DNS) и по IP/CIDR.
### Исправлено
- **AWG2: «звёздочка `*` = весь трафик через VPN».** Раньше `*` (и `*.com`, `*.net`) в зоне «Включить» не заводили в туннель ничего, кроме доменов, которые резолвятся в конкретный IP (например `2ip.ru`), — поэтому «работало только на 2ip». Теперь `*` отдельной строкой во «Включить»-зоне означает «весь трафик» и применяется на уровне файрвола (помечается всё, кроме локальной сети, приватных адресов и самого VPN-сервера) — это надёжно и **не зависит от DNS** (работает и для сайтов с уже закэшированным DNS, и при DoH/DoT). Вместе с «Исключить»-зоной = всё через VPN, кроме неё.
- **AWG2: маски доменов (`*.com`, `*ip*`, `[re]…`) теперь работают, даже если тумблер «перехват DNS» выключен.** Раньше в режиме по умолчанию маски молча игнорировались (их нельзя зарезолвить как обычный домен), и в туннель попадали только «плоские» домены. Теперь любая маска в активной зоне автоматически включает DNS-перехват, который их и обрабатывает.
- **AWG2: «плоские» домены в режиме «по зонам» перестали устаревать.** Фоновое пере-резолвинг доменов раз в ~15 мин не срабатывало для зональной конфигурации (проверялся старый общий режим) — со временем IP доменов «протухали». Теперь пере-резолвинг идёт по фактическому направлению зон.
- **AWG2: «Переразвернуть сервер» больше не ломает существующий туннель.** Повторное развёртывание уже развёрнутого сервера перегенерировало ключи и обфускацию и обнуляло публичный ключ пира — туннель падал. Теперь у развёрнутого сервера ключи/обфускация не трогаются, а пустой публичный ключ пира восстанавливается из приватного.

## [v0.12.4] — 2026-05-31
### Добавлено
- **Telegram-прокси: AWG2 как резервный путь для заблокированных дата-центров (DC1/3/5).** У ряда провайдеров фронты медиа-DC Telegram недоступны напрямую — и MTProto, и SOCKS5 теперь автоматически отправляют эти DC через туннель AWG2, когда он поднят и подключён. Появился общий для обоих прокси выбор **«AWG2-фолбэк»** (на вкладках MTProto и SOCKS5): «Выкл» (обычный фолбэк через Cloudflare-воркер), «Авто — первый доступный AWG2» или конкретный AWG2-сервер. Модель хранит идентификатор сервера и готова к нескольким серверам AWG2 в будущем.
- **AWG2: у каждой зоны своё направление «Включить/Исключить»** (раньше режим был общий на весь список). Если есть хотя бы одна зона «Включить» — через туннель идут только include-зоны (whitelist), exclude-зоны вырезаются; если включений нет, а есть только исключения — через туннель идёт всё, кроме них.
### Исправлено
- **Telegram-прокси: «бесконечная загрузка» вложений/видео.** Корень — у заблокированных DC1/3/5 не было рабочего фронта, и трафик уходил на резервный Cloudflare-воркер, который зависал после ~16 КБ хендшейка. Теперь эти DC ходят на верные фронты через AWG2 (DC1/3 → `149.154.174.100`, DC5 → `149.154.170.100`), а на чтение upstream-WebSocket добавлен тайм-аут простоя — любой залипший апстрим сам разрывается, и клиент переподключается (раньше дедлайна не было, и залип висел вечно).
### Внутреннее
- Рефактор: плоский `internal/app` разнесён по сервисам `internal/services/*` (proxy, monitor, blobs, awgroute, tgws, awg) и утилитам `internal/tools/*` — без изменения поведения.

## [v0.12.3] — 2026-05-31
### Исправлено
- **AWG2: «Сохранить и применить зоны» зависало — кнопка не отжималась, маршруты слетали.** Причина — внутренняя взаимоблокировка при подтверждении маршрутизации: после старта панели модуль маршрутизации мог залипнуть, и любое последующее применение/снятие висело насмерть. Исправлено. Вдобавок применение зон теперь идёт **в фоне** — кнопка не зависает даже на медленных командах роутера.
- **AWG2 (маски): правки зон не применялись сразу, а адреса удалённых масок оставались в туннеле.** Теперь при сохранении новые маски мгновенно применяются к уже открытым доменам (без повторного DNS-запроса с устройства), а адреса убранных масок вычищаются. Выученные адреса и список доменов сохраняются на диск и переживают перезагрузку роутера.
- **AWG2 (маски): уточнён синтаксис в подсказке.** `ip*` — всё, что начинается на «ip» (ipinfo.io); `*ip*` — всё, что содержит «ip» (2ip.ru, myip.ru); `ip.*` (с точкой) — только «ip.что-то». Маски больше не пытаются резолвиться как обычный домен (это давало подвисания).
### Добавлено
- **AWG2: «Эксклюзивный маршрут» (kill-switch).** Включён — сайты из зон не открываются, пока туннель недоступен (без утечки в обычный канал); выключен — при недоступном туннеле открываются обычным прямым соединением.
- **AWG2: один общий список в зоне.** Домены, маски, IPv4 и подсети теперь вписываются вперемешку в одно поле (отдельное поле «IP» убрано). IPv6-адреса принимаются; полная маршрутизация IPv6 через туннель — в планах (домены и так форсируются на IPv4 без утечки).

## [v0.12.2] — 2026-05-31
### Исправлено
- **AWG2: маршрутизация откатывалась, если не успеть нажать «подтвердить».** Теперь после «Применить» подтверждение происходит **автоматически** через несколько секунд: панель доступна по локальному IP независимо от маршрутизации, так что применение не обрывает доступ к ней (а если бы оборвало — авто-подтверждение не пройдёт и сработает авто-откат). Ручная кнопка «✓ Подтвердить» осталась.
- **AWG2 (маски доменов): утечка трафика мимо туннеля по IPv6.** Туннель/ipset пока только IPv4; если у домена есть AAAA-запись, устройство с IPv6 ходило в обход туннеля. Теперь DNS-прокси для **совпавших** доменов возвращает пустой AAAA-ответ — устройство откатывается на IPv4 (который идёт в туннель). Несовпавшие домены работают по IPv6 как обычно.

## [v0.12.1] — 2026-05-31
### Исправлено
- **AWG2: после «Применить» ссылку «подтвердить» было легко не заметить — и маршрутизация откатывалась по таймауту (авто-откат ~90с).** Теперь это заметная кнопка **«✓ Подтвердить (Nс)»** рядом с «Применить» с обратным отсчётом. (Подтверждение — часть защиты: если применение оборвёт связь с панелью, откат вернёт прежнее состояние.)

## [v0.12.0] — 2026-05-31
### Добавлено
- **AWG2: маршрутизация по доменам с поддоменами и масками** (тумблер «Маски и поддомены доменов (перехват DNS)» во вкладке «Маршрутизация»). Панель поднимает прозрачный DNS-перехватчик: DNS-трафик локальной сети (:53) заворачивается на встроенный прокси (iptables REDIRECT для всех LAN-мостов), который форвардит запросы штатному резолверу Keenetic (`ndnproxy`) и при совпадении имени с зоной заводит его IP в туннель (ipset). Форматы записи в зоне:
  - `domain.com` — домен **и все его поддомены** (`a.domain.com`, `x.y.domain.com`);
  - маски `*main.com`, `server*`, `test##.com` (`*` — любая последовательность символов, `#` — ровно один);
  - регулярные выражения `[re]^.*\.cdn\.net$`.
  Так в туннель заводятся целые сервисы с миллионами поддоменов, не перечисляя их вручную. Перехват действует только пока маршрутизация активна и снимается вместе с ней; обычный DNS не ломается (прокси резолвит все имена, в туннель попадают только совпавшие). Ограничение: устройство, использующее шифрованный DNS (DoH/DoT) напрямую, обходит перехват — там запросы роутеру не видны.

## [v0.11.4] — 2026-05-31
### Исправлено
- **AWG2: нельзя было дописать список доменов в зоне — Enter не переходил на новую строку.** Поле доменов/IP при вводе сразу обрезало пробелы и удаляло пустые строки (а с ними и только что введённый перевод строки), поэтому курсор «не пускал» на новую строку. Теперь текст редактируется как есть; очистка (trim + удаление пустых строк) выполняется только при сохранении.
### Добавлено
- **AWG2: тоггл «Это наш роутер (Keenetic)» в окне добавления пира** — отмеченный пир используется кнопкой «Поднять туннель» во вкладке «Маршрутизация» (раньше отметить роутер-пир можно было только через API).
- **AWG2: маршрутизация переживает перезагрузку.** Подтверждённая (commit) сплит-маршрутизация теперь автоматически восстанавливается после перезапуска панели/роутера — сразу как поднимется туннель (та же защита авто-откатом). Сбрасывается только явной кнопкой «Снять маршрутизацию».

## [v0.11.3] — 2026-05-31
### Исправлено
- **КРИТИЧНО: сайты в туннеле AWG2 грузились очень медленно / падали в `ERR_CONNECTION_RESET`, по Wi-Fi часто не открывались вовсе.** Корень — **ускоритель NAT Keenetic** (`nf_conntrack_fastnat`, `nf_conntrack_fastroute`, `net.core.swnat`, `net.hwnat.extif_offload`). Его «быстрый путь» кэширует маршрут потока и обходит пакетную обработку netfilter, поэтому он **не понимает наш policy-routing `fwmark→таблица→awg0` и молча теряет пересылаемые в туннель TCP-сегменты** → обвал в ретрансмиты с экспоненциальным тайм-аутом (1→2→4→8с). Трафик самого роутера шёл мимо ускорителя и был быстрым, а трафик устройств (forward) рушился; Wi-Fi с дополнительными потерями умирал совсем (диагностировано по дампу awg0: 14 ретрансмитов → 0 после отключения). Теперь при включении маршрутизации ускоритель **отключается** (и восстанавливается при снятии), watchdog переустанавливает это, если Keenetic включит обратно. Аппаратный PPE для обычного LAN↔WAN не трогается.
- **AWG2: правила маркировки/NAT/MSS слетали при каждой пересборке firewall Keenetic** → маршрутизация в туннель тихо переставала работать (2ip.io показывал реальный IP). iptables-часть (цепочка маркировки + FORWARD/NAT/MSS) теперь ставится через **ndm-хук `/opt/etc/ndm/netfilter.d/90-awg2.sh`**, который Keenetic сам перезапускает после каждой пересборки firewall (как у nfqws2), плюс watchdog раз в 60с переустанавливает его. `ip rule`/`ip route`/`ipset` Keenetic не трогает.
- **AWG2: MTU/MSS на грани → потеря крупных пакетов** (страница начинала грузиться и зависала). MTU туннеля по умолчанию снижен 1376 → **1280** (безопасно, как у самого Amnezia), MSS жёстко фиксируется `--set-mss 1240` в **обе** стороны вместо `--clamp-mss-to-pmtu` (на обратном направлении `-i awg0` clamp брал MTU LAN-интерфейса 1500, а не туннеля, и крупные исходящие пакеты — большие cookie-заголовки, upload — проваливались).
### Изменено
- **AWG2: клиент-туннель запоминает состояние** — при поднятии сохраняется `client.enabled`, и туннель сам поднимается после перезапуска панели. При опускании сначала снимается сплит-маршрутизация (таблица указывает на awg0, который вот-вот исчезнет), затем гасится интерфейс.

## [v0.11.2] — 2026-05-31
### Исправлено
- **КРИТИЧНО: сплит-маршрутизация AWG2 могла положить весь интернет на Keenetic.** Наша fwmark `0x40000` (бит 18) пересекалась с собственными метками policy-routing Keenetic (`0x0FFFFxxx`, бит 18 в них установлен), а наше `ip rule` стояло выше по приоритету — поэтому оно перехватывало **весь** policy-трафик роутера и гнало его в туннель. Метка изменена на `0x10000000` (свободный бит 28 — вне диапазона меток Keenetic и nfqws2). Дополнительно перед применением добавлена проверка коллизии fwmark: если на роутере уже есть пересекающаяся метка, маршрутизация не применяется.

## [v0.11.1] — 2026-05-31
### Исправлено
- **AWG2: карточка сервера показывала «развёрнут (нет связи)» сразу после успешного деплоя.** Живой статус сервера (`awg show` по SSH) теперь обновляется автоматически — сразу после деплоя и периодически, пока открыта вкладка AWG2 (раньше подтягивался только по ручному запросу, поэтому оставался пустым).

## [v0.11.0] — 2026-05-30
### Добавлено
- **AWG2 — AmneziaWG 2.0 VPN** (новая вкладка «Сервисы → AWG2 VPN», подвкладки **Сервер / Клиенты / Маршрутизация**):
  - **Деплой сервера на свой VPS по SSH** — разворачивает обфусцированный AmneziaWG **2.0** сервер (параметры 2.0: паддинги S3/S4, диапазонные заголовки H1–H4, сигнатурные пакеты I1–I5/CPS) на Ubuntu/Debian VPS. Метод: apt `ppa:amnezia/ppa` (модуль ядра), при провале сборки DKMS — **авто-фолбэк на userspace `amneziawg-go`**. Ключи (X25519/PSK) генерируются на роутере (чистый Go), обфускация рандомизируется при первом деплое. SSH с host-key TOFU, секреты передаются только через stdin; пароль/ключи хранятся 0600 и не отдаются в API.
  - **Клиенты (пиры)** — генерация пар ключей и клиентских `.conf` (с совпадающей обфускацией), живое добавление пира на сервер (`awg syncconf`), статус (handshake/трафик), скачивание/показ конфига.
  - **Keenetic как клиент** — установка нашей сборки движка `amneziawg-go` на роутер и управление туннелем `awg0` напрямую по UAPI-сокету из Go (без C-утилиты `awg`); поднятие/опускание без смены маршрута по умолчанию.
  - **Сплит-маршрутизация по доменным зонам/IP** — режимы *exclude* (всё через VPN, кроме зон — напр. `.ru` мимо), *include* (только зоны — через VPN), а также *full*/*off*. Механизм: ipset + fwmark + `ip rule`/таблица; локальная сеть, приватные адреса и сам сервер VPN всегда идут в обход туннеля. **Защита: серверный «dead-man's switch» — авто-откат ~90с, если применение не подтверждено (или панель потеряла связь);** очистка утёкшего состояния при старте и снятие маршрутизации при выключении.
- **Сборка движка в CI** — только `amneziawg-go` (чистый Go, CGO off → статика, работает на Entware без musl) для arm64/arm/mips/mipsle, как ассеты релиза `awg-engine-linux-<arch>.tar.gz`; ставятся на роутер по запросу и управляются по UAPI. C-утилита `awg` и musl-тулчейн больше не нужны.
### Изменено
- Добавлена зависимость `golang.org/x/crypto` (SSH + curve25519), закреплена `v0.31.0` ради совместимости с `go 1.22`.

## [v0.10.2] — 2026-05-30
### Исправлено
- **`nfqws-keenetic-web` (и сам init NFQWS2) показывали nfqws2 как «не запущен»,
  хотя он работает.** Корень — имя нашего бинарника. Сторонняя панель спрашивает
  статус через `/opt/etc/init.d/S51nfqws2 status`, а его `is_running()` использует
  `pgrep -nf /opt/usr/bin/nfqws2` — этот шаблон **подстрокой** совпадал с нашим
  `/opt/usr/bin/nfqws2-strategy` и, когда наш PID оказывался новее (после нашего
  обновления/перезапуска), `-n` (самый новый) возвращал наш процесс, а не nfqws2.
  init сравнивал чужой PID со своим pidfile, не совпадало → «stopped». Это же
  ломало автозапуск nfqws2 при загрузке/перезагрузке (корень из v0.9.3/v0.10.0).
### Изменено
- **Наш бинарник переименован `/opt/usr/bin/nfqws2-strategy` → `/opt/usr/bin/n2s`**,
  чтобы его путь больше никогда не совпадал подстрокой с `/opt/usr/bin/nfqws2`.
  Это устраняет коллизию в корне (а не маскирует перезапуском). `install.sh`,
  `update.sh`, `uninstall.sh` и init `S52` обновлены; `update.sh`/`install.sh`
  **мигрируют** существующие установки (удаляют старый бинарник, перегенерируют
  init, `is_running` теперь сверяет cmdline с `n2s`). Имя ассета релиза
  (`nfqws2-strategy-linux-<arch>`), путь данных `/opt/etc/nfqws2-strategy` и имя
  init-файла не изменились — самообновление с прежних версий продолжает работать.
- При выкатке в прод nfqws2 один раз корректно перезапускается, чтобы его pidfile
  заполнился заново и статус снова читался как «running».

## [v0.10.1] — 2026-05-30
### Добавлено
- **Telegram SOCKS5-прокси** (вкладка «Сервисы → Telegram», подвкладки **MT Proto**
  и **SOCKS5**) — на базе **TGLock** (github.com/by-sonic/tglock), адаптирован под нас.
  Трафик к дата-центрам Telegram туннелируется по **WSS к web.telegram.org** (обход
  блокировки по IP — переиспользует проверенный WS-транспорт MTProto-прокси и
  надёжный web-front IP, т.к. DNS отдаёт заблокированные IP), остальные адреса
  проксируются напрямую (полноценный SOCKS5). Опционально — защита логином/паролем.
  Подключается в Telegram как обычный SOCKS5 (есть `tg://socks` ссылка). Слушает
  LAN, по умолчанию порт 1080, выключен. Эндпоинты `GET /api/socks5`,
  `POST /api/socks5/{config,start,stop}`.
- **Управление NFQWS2 с Дашборда** — карточка движка показывает статус (очередь
  активна/нет) и кнопки **Старт / Стоп / Reload / Перезапуск** (`POST /api/nfqws2/start`,
  `/stop`; reload и restart уже были). Stop/Перезапуск спрашивают подтверждение
  (прерывают обход), Reload (SIGHUP) безопасен. Добавлена карточка статуса **SOCKS5**.
- **Единое окно обновлений** — вместо нескольких кнопок одна «Доступны обновления ·
  N»; по нажатию — модалка со списком пакетов (панель, движок NFQWS2), чекбоксы
  (по умолчанию все), «Обновить выбранные». Меньше нагромождения на мобильном.
- **Тема** полностью в боковой навигации (Авто / Светлая / Тёмная) на всех размерах
  экрана; синхронизируется между всеми экземплярами. **Версия движка NFQWS2** теперь
  показана в навигации под пунктом NFQWS2 (а не в шапке).
- **Отключение HTTP-логов** — переключатель в «Система» убирает шумные строки
  «GET /api/… 14ms», остальные логи (tgws, trace и т.д.) продолжают писаться.
### Технически
- Бэкенд: `internal/tgws/socks5*.go` (SOCKS5-фронтенд + прозрачный мост, переиспользует
  `connectWS`/`rawWebSocket`), `internal/app/socks5.go`, маршруты + `Nfqws2Start/Stop`.
  DC берётся из `obfuscated2`-init (AES-256-CTR, как в TGLock). Фронтенд:
  `features/telegram/{Telegram,MtProto,Socks5}.tsx`, дашборд-контролы, единое окно
  обновлений в `TopBar`, тема в `SideNav`/`Система`. Сборка ~456 КБ / gzip ~136 КБ.

## [v0.10.0] — 2026-05-30
### Добавлено
- **Вкладка «NFQWS2» (Сервисы → NFQWS2)** — управление живым движком обхода DPI
  прямо из нашей панели, чтобы полностью отказаться от стороннего
  `nfqws-keenetic-web`. Три подвкладки:
  - **Конфиг** — редактор `nfqws2.conf`: блок **быстрых настроек** (WAN‑интерфейс,
    режим списков `MODE_LIST/AUTO/ALL`, TCP/UDP‑порты, NFQUEUE, политика Keenetic,
    IPv6, исключение политики, отладочный лог), который правит соответствующие
    строки, **плюс полноценный текстовый редактор всего файла** (стратегии
    `NFQWS_ARGS…` правятся здесь).
  - **Скрипты** — Lua‑скрипты движка (`zapret-*.lua`): просмотр (с прозрачной
    распаковкой `.gz`), редактирование, создание, загрузка, скачивание, удаление.
  - **Списки** — списки доменов/IP (`user/auto/exclude/ipset/ipset_exclude.list`):
    редактирование, **дедупликация**, очистка, создание, загрузка, скачивание,
    удаление. Критичные файлы защищены от удаления (🔒).
- **Версия движка NFQWS2 рядом с версией нашего пакета** в шапке. Если на GitHub
  (`nfqws/nfqws2-keenetic`) есть более новый релиз — версия подсвечивается и
  появляется кнопка обновления (`opkg upgrade nfqws2-keenetic`; обновляется только
  движок, **роутер не перезагружается**).
- **«Применить (reload)»** — мягкая перезагрузка движка по `SIGHUP` (перечитывает
  списки/конфиг **без обрыва очереди 300**); **«Перезапустить»** — полный
  перезапуск (для смены портов/интерфейса/стратегий).
- Эндпоинты `GET/POST/DELETE /api/nfqws2/file…`, `…/files`, `…/file/{create,upload,download}`,
  `…/version`, `…/update/check`, `…/update`, `…/reload`.
### Безопасность
- Файловый доступ строго ограничен: клиент выбирает только *тип* (conf/list/lua),
  каталог задаёт сервер; имя приводится к базовому и проверяется по якорному
  регэкспу (стем + разрешённое расширение) — обхода каталога нет. `reload`
  отправляет `SIGHUP` только процессу, у которого `argv[0]` — ровно `nfqws2`
  (а не наш `nfqws2-strategy`).
### Исправлено
- **Наш сервис теперь поднимается после перезагрузки роутера.** Pidfile лежит на
  постоянном `/opt` (ubifs) и переживает ребут; старая проверка `is_running()`
  (`kill -0` по сохранённому PID) могла принять **переиспользованный после ребута
  PID** за наш — тогда `start()` считал, что сервис уже работает, и не запускал
  его. Теперь `is_running()` дополнительно проверяет, что процесс с этим PID —
  действительно `nfqws2-strategy` (по `/proc/<pid>/cmdline`), а `start()` чистит
  устаревший pidfile. `install.sh` и `update.sh` обновляют init‑скрипт (т.е.
  `update.sh` чинит и уже установленные копии). *(Это НЕ было связано с кнопкой
  перезапуска из v0.9.3 — `killall nfqws2` не трогает процесс `nfqws2-strategy`.)*
- **Мобильная шапка**: при доступном обновлении кнопка больше не «уезжает» за
  край экрана (компактный вид `↑<версия>` на узких экранах; на десктопе — полный
  текст; бренд и кнопка ручной проверки сворачиваются на мобильном).
### Технически
- Бэкенд: `internal/app/nfqws2.go` (+ сплит `nfqws2_linux.go`/`nfqws2_other.go`
  для `/proc` и `SIGHUP`), новые маршруты в `server.go`, поля `Nfqws2Repo`/
  `Nfqws2Pkg` в конфиге. Фронтенд: `features/nfqws2/{Nfqws2,FileManager,ConfigPane}.tsx`,
  чип версии движка в `TopBar`. Сборка ~445 КБ / gzip ~134 КБ.

## [v0.9.3] — 2026-05-30
### Добавлено
- **Кнопка «Перезапуск» на Дашборде** — выбор сервисов (NFQWS2 / TG WS Proxy) и
  их перезапуск прямо из веб‑интерфейса, без захода по SSH. Для **NFQWS2**
  выполняется надёжное восстановление (стоп → `killall nfqws2` → старт), которое
  лечит ситуацию «после перезагрузки роутера nfqws2 не поднимается». **Роутер при
  этом НЕ перезагружается** — перезапускаются только выбранные сервисы.
  Эндпоинт `POST /api/services/restart`.
### Диагностика
- **Найдена причина «после ребута nfqws2 не стартует».** Апстримный init
  `S51nfqws2` в `is_running()` ищет процесс через `pgrep -nf /opt/usr/bin/nfqws2`,
  а эта строка — **подстрока** нашего `/opt/usr/bin/nfqws2-strategy` (и `-n`
  выбирает именно наш, как более новый). Init принимает наш процесс за nfqws2,
  считает сервис «не запущенным», при stop не убивает настоящий nfqws2 — тот
  остаётся «осиротевшим» и держит очередь 300, поэтому свежий старт не может её
  занять. Кнопка «Перезапуск» выполняет корректное восстановление (`killall
  nfqws2` ищет по точному имени процесса и наш `nfqws2-strategy` не трогает).
  Постоянное исправление (переименование бинаря, чтобы не матчился) — отдельно.

## [v0.9.2] — 2026-05-29
### Исправлено
- **Скорость WAN больше не отображается «сырым» дробным числом** (например
  `453.0497592295345 Б/с`) — байтовые значения округляются (`human()` теперь
  округляет суб‑килобайтные величины до целого).
- **Выравнивание статуса в «TG WS Proxy»** — строка «слушает порт …» больше не
  «всплывает» над переключателем: ряд переведён на `items-center`, убран лишний
  отступ `mb-4` у подписи.

## [v0.9.1] — 2026-05-29
### Исправлено / Изменено (UX‑полировка)
- **Дашборд**: четыре карточки статуса теперь одного размера в одном ряду
  (детерминированная сетка 1/2/4 вместо «плавающей» — WAN больше не уезжает на
  отдельную строку), а у карточки **WAN** появилось крупное число (текущая
  скорость ↓) для единообразия с остальными. При загрузке вместо широкого пустого
  блока показывается **скелет** карточек.
- **Чекбоксы в таблицах** выровнены по центру строки (раньше прижимались к верху).
- Кнопки‑действия в таблицах больше не ломают раскладку ячейки — обёрнуты в
  контейнер вместо `display:flex` прямо на `<td>` (Прогоны / Списки / Стратегии).
- Нативные `confirm()` заменены на единый **диалог подтверждения** в стиле
  приложения (Base UI): удаление списков/стратегий/блобов, очистка корзины,
  обновление сервиса; у необратимых действий — красная кнопка.
- Скелетоны на вкладке «Соединения» при первой загрузке; единый ритм отступов
  карточек; фокус‑кольца и `aria-label` у сегментных переключателей и
  кнопок‑иконок; тосты помечены live‑region (`role=status`).

## [v0.9.0] — 2026-05-29
### Изменено
- **UI переведён на shadcn/ui на базе Base UI.** Примитивы `Button`/`Card`/`Badge`/
  `Input`/`Textarea` переписаны в стиле shadcn (на `class-variance-authority`), а
  `Modal`→диалог и `Switch` — на headless-компонентах **Base UI** (`@base-ui/react`):
  фокус‑ловушка, блокировка прокрутки фона, доступность с клавиатуры. Исходники
  компонентов лежат в репозитории (`frontend/src/components/ui/`) — их можно править
  под себя. Внешний вид (палитра Keenetic, тёмная/светлая темы) сохранён через мост
  CSS‑токенов. Новые зависимости: `@base-ui/react`, `class-variance-authority`,
  `clsx`, `tailwind-merge`; вес бандла (один инлайн `index.html`) — ~424 КБ,
  gzip ~129 КБ.
- **Адаптивная (мобильная) вёрстка.** На узких экранах боковое меню стало выезжающей
  панелью с кнопкой‑бургером в шапке; на десктопе — прежняя фиксированная колонка.
  Отступы и ширина контента подстраиваются под экран, широкие таблицы прокручиваются
  по горизонтали, а двухколоночные вкладки («Прогоны», «Списки») складываются в одну
  колонку на телефоне. JSON‑API и логика Go не менялись.

## [v0.8.4] — 2026-05-29
### Добавлено
- **Перебор по SNI.** На вкладке «Стратегии» — список доменов (SNI); в прогоне
  каждая стратегия с фейк‑hello (`sni=`) перебирается по этим доменам (каждый
  отдельным проходом), затем тестируется её собственный SNI. Список сохраняется
  между запусками (`GET/POST /api/strategies/sni`).
### Изменено
- **Снятые ClientHello сортируются по размеру (меньшие — выше)** — меньший hello
  лучше подходит как фейк (умещается в пакет). Проверка подтвердила: снятый блоб
  байт‑в‑байт верен (длина записи и handshake сходятся), крупный размер задаёт сам
  клиент — браузеры шлют большие hello (GREASE/расширения, ~1500–1900 Б), а
  curl/генератор — компактные (~300–520 Б).

## [v0.8.3] — 2026-05-29
### Исправлено
- **Снятый/сгенерированный блоб теперь принимается nfqws2.** Lua-имя блоба бралось
  из имени файла (по SNI, напр. `clienthello_edge.microsoft.com`) и содержало
  точки — nfqws2 отвергал его как «bad identifier», и прогон со своим блобом падал
  («nfqws start timeout»). Имя теперь приводится к корректному идентификатору
  (точки/дефисы → `_`); сам файл и его отображаемое имя не меняются.
- **Прогон больше не пропадает при переходе на другую вкладку** — активный прогон
  и его опрос вынесены в общий стор, так что он продолжается и виден при возврате.
### Добавлено
- **Проверка валидности блоба «на месте»** — снятые `ClientHello` помечаются ✓/✗
  с пояснением (валидность, SNI, предупреждение о крупном фейке), а у каждого блоба
  в списке есть кнопка «проверить» (`GET /api/blobs/{name}/validate`).
- **Лог прогона** — справа от формы живой лог хода подбора с ошибками по каждой
  стратегии.
- **Вкладка «Система»** (раздел «Управление») — выключение авторизации
  (с подтверждением) и логирования; настройки сохраняются (`/api/system/settings`).
- **Поиск** по тексту в результатах прогона и в рабочих стратегиях списка;
  **поиск по имени и пагинация** в блобах и корзине.
### Изменено
- **Порядок блобов в прогоне** — сначала тестируются выбранные блобы (фейк `blob=`),
  затем — пейлоад по умолчанию (`tls_clienthello`).

## [v0.8.2] — 2026-05-29
### Исправлено
- **Списки больше не «белеют».** Открытие списка без IP (или без доменов) роняло
  страницу: пустые срезы приходили как `null`, и UI падал на `.join`. Теперь
  пустые списки сериализуются как `[]`, а UI устойчив к `null`.
### Изменено
- **Маршрутизация переведена на History API** вместо хэша: адреса вида `/lists`,
  `/runs` (без `#`), работают навигация, кнопки «назад/вперёд» и прямые
  ссылки/обновление страницы (сервер отдаёт UI на любой не-`/api` путь). Пункты
  бокового меню — настоящие ссылки.
- **Понятнее выбор фейкового пейлоада в «Прогонах».** Список блобов переименован в
  «Фейк-пейлоад (blob)» с пояснением: выбранный блоб подставляется в стратегии как
  фейк (`blob=`), а `--payload=tls_client_hello` в аргументах — это L7-фильтр (на
  какие пакеты влиять), а не сам пейлоад. Сам механизм работал и раньше, путала
  именно подпись.

## [v0.8.1] — 2026-05-29
### Добавлено
- **Корзина для блобов** — удаление своего блоба больше не безвозвратно: он
  уходит в корзину (на вкладке «Блобы»), откуда его можно восстановить или
  удалить навсегда. Системные блобы не трогаются.
- **Создание блоба (TLS ClientHello)** на вкладке «Блобы», двумя способами:
  - **Снять с трафика** — выбираете устройство и длительность, сервис снимает
    `tcpdump`-ом его трафик на :443, вытаскивает отправленные `ClientHello`
    (с разбором SNI) и предлагает сохранить любой как блоб. `tcpdump` ставится
    по запросу (как в v0.8.0). Эндпоинты `POST /api/devices/{ip}/blobcap`,
    `GET /api/blobcap/{id}`, `POST /api/blobcap/{id}/save`.
  - **Сгенерировать** — указываете домен (SNI), при желании ALPN и версию TLS —
    собирается настоящий `ClientHello` без перехвата (`POST /api/blobs/generate`).

## [v0.8.0] — 2026-05-29
### Добавлено
- **Живые графики на дашборде** — карточка «Нагрузка» с четырьмя мини‑графиками
  за ~5 минут: активные соединения, пакеты DPI в секунду (по приросту счётчика
  очереди nfqws2), скорость WAN ↓/↑. Дополняют числовые карточки — видно динамику,
  а не только мгновенные значения.
- **Захват пакетов устройства (`.pcap`)** — на вкладке «Устройства» у каждого
  устройства кнопка «Захват .pcap»: сервис запускает `tcpdump` на LAN‑мосту
  устройства (br0/br2, где виден его реальный IP до NAT) и 30 секунд пишет полный
  дамп трафика. Готовый `.pcap` скачивается и открывается в Wireshark — детальный
  разбор дропов, ретрансмитов и RST (обрывы в играх/звонках), глубже трассировки
  на уровне conntrack. Эндпоинты `POST /api/devices/{ip}/pcap`,
  `GET /api/pcap/{id}`, `GET /api/pcap/{id}/download`.
- **Установка `tcpdump` по запросу** — если `tcpdump` на роутере не установлен,
  при первом захвате появляется модалка с предложением поставить его через `opkg`
  (~1–2 МБ); при согласии пакет ставится и захват продолжается автоматически, при
  отказе — отмена. Установка ограничена строгим белым списком (только `tcpdump`).
  Эндпоинт `POST /api/system/install`.

## [v0.7.0] — 2026-05-28
### Добавлено
- **Вкладка «Логи»** (раздел «Управление») — живой просмотр логов сервиса по
  модулям, включая **TG WS Proxy** (модуль `tgws`). Внутренний кольцевой буфер
  (`internal/logbuf`) перехватывает вывод логгера (модуль определяется по
  префиксу строки: `tgws`/`http`/`trace`/`system`…); фильтр по модулю, пауза,
  очистка, авто-прокрутка. Логи по-прежнему пишутся и в файл.
- **Трассировка устройства (30 с)** — на вкладке «Устройства» у каждого
  устройства кнопка «Отследить 30с»: сервис каждые 0,5 с снимает conntrack по
  этому устройству и пишет таймлайн его соединений — новые, «нет ответа»
  (`[UNREPLIED]`), закрытые/сброшенные (`GONE`). Удобно ловить обрывы в
  играх/звонках: видно, какое соединение к серверу и когда пропало. Результат
  виден вживую (с прогрессом), пишется в «Логи» (модуль `trace`) и выгружается
  текстовым файлом. Эндпоинты `POST /api/devices/{ip}/trace`, `GET /api/trace/{id}`.
  Полноценный per-packet захват потребовал бы `tcpdump` (на роутере его нет),
  а трассировка на уровне соединений conntrack доп. пакетов не требует.

## [v0.6.0] — 2026-05-28
### Изменено
- **Веб-интерфейс переписан на TypeScript + Tailwind CSS v4** с чистой
  архитектурой: типизированный слой API (`types/api.ts` + `lib/`), UI-примитивы
  (`components/ui/`), лейаут (`components/layout/`) и по папке на фичу
  (`features/<tab>/`). Строгий TypeScript (`tsc --noEmit` в сборке), темизация
  через семантические CSS-токены (Tailwind `@theme inline`) — светлая / тёмная /
  системная. Сборка по-прежнему в один минифицированный файл (~294 КБ, ~88 КБ
  gzip), отдаётся с gzip. Внешний вид, поведение и JSON-API без изменений.

## [v0.5.0] — 2026-05-28
### Изменено
- **Веб-интерфейс полностью переписан на React 19 + Vite.** Собирается в один
  минифицированный самодостаточный файл (`vite-plugin-singlefile`, ~279 КБ, ~84 КБ
  gzip) и встраивается в бинарь; сервер отдаёт его с gzip. JSON-API и вся логика
  бэкенда без изменений.
- **Новый лейаут в стиле Keenetic** — тёмная/светлая тема (по умолчанию
  системная, переключатель в шапке), боковое меню со смысловыми группами
  (Статус / Подбор / Списки и данные / Сервисы), фиксированные шапка и меню —
  скроллится только область контента.
### Исправлено / улучшено (UI)
- Данные при автообновлении больше не «мигают» повторной анимацией — строки
  обновляются на месте.
- Пагинация (показывать 20/50/100/все) переехала под таблицы.
- В результатах прогона добавлен фильтр «Показывать»: все · ≥1 цель пройдена ·
  ≥50% · ≥75% · 100% целей.
- В «Рабочих стратегиях списка» появилась колонка **DNS** — видно, через какой
  DNS найдена стратегия (раньше это терялось при сохранении в список).

## [v0.4.1] — 2026-05-28
### Исправлено
- **Обновление/перезапуск нашего сервиса больше не ломает основной nfqws2.**
  Раньше при остановке активный прогон убивался вместе с процессом, а его
  временные правила iptables (песочницы `STRAT_*`) оставались — в частности
  правило `CONNMARK 0x20000000`, помечающее соединение как исключённое из
  основного nfqws2. После рестарта соединения, чей исходящий порт попадал в
  «утёкший» диапазон, переставали обходиться DPI — выглядело как «nfqws2 упал».
  Теперь сервис при остановке (SIGTERM) отменяет активный прогон/проверку и
  гарантированно сносит все свои песочницы (`STRAT_*`) и оставшиеся тестовые
  процессы nfqws2 (по метке `--writeable=/tmp/nfqws2-strategy/`), а **при запуске
  подчищает утёкшее с прошлого раза — то есть уже сломанная установка чинится
  сама при первом старте новой версии.** Основной nfqws2 (очередь 300) при этом
  не затрагивается. Init-скрипт при `stop` дожидается завершения процесса и
  делает `kill -9` как запасной вариант (для новых установок).

## [v0.4.0] — 2026-05-28
### Добавлено
- **Дашборд** — главная страница теперь сводка (вместо «Списков»): статистика
  TG WS Proxy, активные соединения (всего / максимум, по протоколам, «не
  отвечают»), пакеты DPI-движка (очередь NFQUEUE 300 — обработано, в очереди,
  отброшено) и трафик WAN (скорость считается из разницы соседних замеров).
  Обновляется вживую, пока вкладка открыта.
- **Вкладка «Соединения»** — живая таблица активных соединений из conntrack:
  протокол, состояние, источник (LAN), назначение, порт, трафик, зона. Фильтр
  (IP/порт/протокол/состояние), сортировка по колонкам, переключатель «только
  проблемные» и пагинация.
- **Вкладка «Активность устройств»** — соединения сгруппированы по устройству
  LAN (IP + MAC + мост br0/br2). Для каждого устройства видно, что работает и
  что «не отвечает» (conntrack `[UNREPLIED]` или TCP `SYN_SENT`); недоступные
  адреса одной кнопкой «→ В прогон» отправляются на вкладку «Прогоны» для
  подбора стратегий.
- Данные берутся напрямую из ядра (`/proc/net/nf_conntrack`,
  `/proc/net/netfilter/nfnetlink_queue`, `/proc/net/arp`, `/proc/net/dev`) —
  без сторонних утилит; счётчики байт под аппаратным offload ([FASTNAT]) могут
  отставать, поэтому используются только для отображения, а определение
  «не отвечает» опирается на состояние и флаги (они корректны всегда).

## [v0.3.0] — 2026-05-28
### Добавлено
- **Вкладка «DNS»** — список шифрованных DNS-серверов (DoH/DoT) с добавлением,
  удалением и сбросом к стандартным. По умолчанию засеяны провайдеры Google,
  Cloudflare, Comss, Yandex, xbox-dns, GeoHide и AdGuard (DoH и, где
  поддерживается, DoT — всего 13 записей).
- **DNS в прогоне** — в форме прогона появился чек-лист DNS: каждая стратегия
  тестируется через каждый выбранный DNS (матрица «стратегия × DNS»); пусто =
  системный резолвер. В таблице результатов добавлена колонка «DNS» с
  подчёркнутым именем использованного сервера (по ней тоже работает сортировка).
- Резолвинг целей через выбранный DNS встроен в сам сервис: DoH (POST
  `application/dns-message`, RFC 8484) и DoT (TLS на `:853` с length-prefix),
  с кэшем на время прогона. Цель резолвится в IP выбранным DNS, соединение идёт
  к этому IP, а SNI/Host остаётся исходным хостом — так видно, какой DNS вместе
  с какой стратегией реально открывает доступ.

## [v0.2.2] — 2026-05-28
### Изменено
- UX таблиц: длинные строки аргументов больше не растягивают таблицу по
  горизонтали (перенос + ограничение в 3 строки, полный текст по наведению),
  а колонка с кнопками действий «прилипает» к правому краю — до «Применить» /
  экспорта больше не нужно скроллить вбок.
- В «Рабочих стратегиях списка» добавлена пагинация (20/50/100/Все, по
  умолчанию 20), прокрутка с липкой шапкой и заглушка, когда рабочих стратегий
  ещё нет.

## [v0.2.1] — 2026-05-28
### Добавлено
- Таблица результатов прогона: пагинация с выбором числа строк
  (20/50/100/Все, по умолчанию 20) и прокрутка с «липкой» шапкой.
- Во время прогона рядом с числом потоков показывается «найдено N · с ошибкой M».
- При импорте блобов дубликаты (уже существующие) пропускаются с уведомлением —
  загружаются только новые.
### Изменено
- Кнопка «Удалить выбранные» на вкладке «Блобы» показывается только когда выбран
  хотя бы один пользовательский блоб.
### Исправлено
- Выровнена высота кнопок действий в строке результатов (кнопка экспорта была
  ниже остальных).

## [v0.2.0] — 2026-05-28
### Добавлено
- **TG WS Proxy** — интегрирован проект [tg-ws-keenetic](https://github.com/Omn1z/tg-ws-keenetic),
  переписанный с Python на Go и встроенный в сервис отдельной вкладкой
  «TG WS Proxy». Это Telegram MTProto → WebSocket прокси прямо на роутере:
  клиенты в LAN ходят на `<роутер>:порт`, трафик идёт к Telegram по WSS
  (`kws*.web.telegram.org`) через указанный IP DC. Полный паритет с оригиналом:
  обфускация MTProto (AES-CTR, пере-шифрование без раскрытия полезной нагрузки),
  Fake-TLS-маскировка, пул «горячих» WS-соединений с прогревом, запасные пути —
  Cloudflare Worker / пул CF-доменов / прямой TCP к IP DC.
- Вкладка показывает статус и статистику (соединения, трафик, пул, ошибки),
  готовую `tg://` ссылку с кнопкой «Копировать», генерацию секрета и настройки
  (порт, DC-редиректы, Fake-TLS-домен, размер пула/буфера, CF-fallback,
  PROXY protocol, хост для ссылки).
- Прокси **выключен по умолчанию** (порт 1433), состояние сохраняется и
  восстанавливается при перезапуске сервиса; включение/выключение —
  переключателем во вкладке.

## [v0.1.9] — 2026-05-28
### Добавлено
- Список блобов теперь таблица с чекбоксами: массовый выбор («выбрать все»),
  удаление пользовательских блобов (по одному и пачкой) и экспорт выбранных в
  ZIP — включая системные блобы.
### Изменено
- В карточках и выпадающих списках списков показывается и число IP.
### Исправлено
- Переключатель «Автоподбор» выровнен по полю «Потоков».
- Стрелка у выпадающих списков теперь с корректным отступом (своя иконка).

## [v0.1.8] — 2026-05-28
### Добавлено
- Экспорт всех блобов в ZIP и импорт блобов через ZIP или мультизагрузку
  (несколько файлов сразу) в зоне загрузки.
- Экспорт и импорт стратегии одним ZIP-архивом вместе с её блобами — чтобы
  делиться рабочими стратегиями. Кнопка экспорта в результатах прогона, в
  каталоге и в рабочих стратегиях списка; импорт — во вкладке «Стратегии».
- Кнопка «+ поток» во время прогона: потоки можно добавлять на лету для
  ускорения подбора (до 8).
### Исправлено
- Быстрая отмена прогона — отмена сразу прерывает текущие проверки (контекст
  прокидывается в зонды), статус мгновенно становится «cancelled».

## [v0.1.7] — 2026-05-28
### Добавлено
- Создание списков вынесено в отдельную вкладку «Списки». Появилась вкладка
  «Прогоны» с выбором источника целей: сохранённый список, категория
  GeoSite/GeoIP или произвольный текст (домены/IP).
- BlockCheck тоже умеет выбирать источник: список / GeoSite-GeoIP / текст.
- Значительно расширен каталог автоподбора (~51 стратегия), включая
  многострочные `--lua-desync`: hostfakesplit, разные SNI, tcp_ts_up / tcp_md5 /
  badsum, seqovl-паттерны, fakeddisorder и др.
### Исправлено
- Переключатель «Автоподбор» выровнен по вертикали.
- При отмене прогона/проверки кнопка отмены и индикатор прогресса сразу
  скрываются — как до запуска.

## [v0.1.6] — 2026-05-28
### Исправлено
- Выбранные для прогона блобы теперь действительно используются: каждый
  выбранный блоб подставляется как fake-payload и проверяется отдельным
  прогоном (раньше всегда брался `tls_clienthello`).
- Форма входа: логотип отцентрован.
- Прогон стратегий: подсказка про автоподбор больше не сдвигает список блобов.
- Кнопка удаления списка перенесена в шапку карточки списка.
### Добавлено
- В таблице результатов прогона первой колонкой выводится бадж статуса
  (OK / нет / ошибка), по нему можно сортировать.
- Выбор категории GeoSite/GeoIP прямо на форме списка (добавление целей в
  текущий список).
### Изменено
- При включённом автоподборе кнопка «Выбрать все» отключается, а отметки
  стратегий снимаются.
- Убраны переключатель «Включать IP» (IP из списка теперь участвуют всегда) и
  необязательное поле «Тестовый URL».

## [v0.1.5] — 2026-05-28
### Добавлено
- **Автоподбор стратегий** — режим прогона, который сам перебирает встроенный
  каталог кандидатов (≈30 проверенных комбинаций desync) с учётом выбранных
  блобов и целей списка (домены/IP, в т.ч. импортированных из GeoSite/GeoIP).
  Перед перебором делается базовый замер без обхода, поэтому проверяются только
  реально заблокированные цели; рабочие стратегии сохраняются и сортируются по
  скорости.
- **BlockCheck** — отдельная вкладка: проверка блокировки целей списка без
  обхода (тестовое соединение исключается из основного сервиса nfqws2 и не
  обходится). Вердикт по каждой цели: доступен / таймаут / RST / обрыв на
  ~16 КБ / DNS / отказ.
- Выбор стратегий и блобов для прогона — списками чекбоксов с кнопкой
  «Выбрать все» (умный тоггл: выделяет невыбранное, либо снимает все галочки).
### Изменено
- Таблица результатов прогона обновляется по мере проверки — каждая
  проверенная стратегия сразу попадает в результаты.
- Ручное добавление стратегии теперь валидируется (как в nfqws2-keenetic
  запрещён `--new`; плюс проверка имён методов `--lua-desync`/`--dpi-desync`).

## [v0.1.4] — 2026-05-28
### Исправлено
- Поле ввода пароля на экране входа было без стилей (CSS-селектор не включал
  `input[type=password]`) — теперь оформлено как остальные поля.
- Обновление из интерфейса при включённой авторизации: оверлей ждал
  защищённый `/api/config` (после перезапуска сессия сбрасывалась → 401) —
  теперь опрашивает публичный `/api/auth/status` (в него добавлена версия) и
  корректно подхватывает новую версию.

## [v0.1.3] — 2026-05-28
### Добавлено
- **Авторизация веб-интерфейса** по логину/паролю — проверка против системного
  аккаунта роутера (`/opt/etc/passwd` / `/etc/shadow`, crypt), как у
  nfqws-keenetic-web. Сессия в cookie, выход, переключатель в настройках
  (по умолчанию включена). Аварийное отключение через `N2S_NOAUTH=1`.
- **Выбор блобов для прогона** — в настройках прогона можно отметить блобы
  (системные и пользовательские); выбранные загружаются во все тестируемые
  стратегии (`--blob=имя:@путь`), чтобы стратегии могли на них ссылаться.
- **GeoSite/GeoIP** — загрузка файла `geosite.dat`/`geoip.dat` (формат v2ray)
  или текстового списка, просмотр категорий и импорт категории (с лимитом) в
  тестовый список.

## [v0.1.2] — 2026-05-28
### Добавлено
- Тёмная тема: по умолчанию следует настройке браузера, переключатель в шапке
  (авто / светлая / тёмная) и override через `?theme=`.
- Удаление списка прямо из карточки в боковой панели.
- Загрузка блобов через drag & drop со стилизованным выбором файла.
### Исправлено
- Устаревший UI после самообновления: ссылки на ассеты версионируются
  (`?v=<версия>`) и отдаются с `Cache-Control: no-store`.

## [v0.1.1] — 2026-05-28
### Добавлено
- Самообновление из интерфейса (проверка GitHub Releases, скачивание, замена
  бинарника и перезапуск сервиса).
- Полный редизайн интерфейса в стиле Keenetic OS с анимациями.

## [v0.1.0] — 2026-05-28
### Добавлено
- Первый релиз: веб-инструмент автоподбора рабочих стратегий обхода DPI для
  nfqws2 (zapret2) — списки доменов/IP, многопоточные изолированные прогоны,
  метрики (задержка / скорость / коэффициент) с сортировкой, пользовательские
  блобы, применение стратегии в конфиг, установщик, мульти-арч сборки.
