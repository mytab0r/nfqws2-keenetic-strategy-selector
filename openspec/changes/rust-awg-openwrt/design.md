# Design: AWG на Rust, OpenWrt-first

## Контекст

- Панель — Rust, ставится на Keenetic (Entware, прошивка 4.9-ndm) и OpenWrt.
- Сейчас туннели поднимает внешний `amneziawg-go` (userspace, UAPI-сокеты
  `/var/run/amneziawg/<iface>.sock`); панель читает пиры из этих сокетов.
- На Keenetic прошивка сама держит `nwg*` (kernel WireGuard + `xt_WGOBFS`),
  сокетов нет, маршруты — в политиках прошивки.
- На OpenWrt панель должна вести свои туннели и списки.

## Решения

### 1. Платформа и источник интерфейсов

Детект по трём состояниям, а не по двум. Один источник истины — функция
`platform(root)` (выносится в общий crate), переиспользуемая `paths.rs` и
`router-command`; ссылаемся на функцию, не на строки файлов:

- `keenetic`: `/bin/ndmc` + `/opt/bin/sh`;
- `openwrt`: `/etc/openwrt_release` или `/etc/rc.common`;
- `unknown`: всё остальное (dev-хост, не-Keenetic Entware).

`iface_source` выводится из платформы, отдельного поля в профиле НЕТ:
`keenetic → firmware`, `openwrt/unknown → custom`. Третья ось выбора
(`install`: userspace/kernel) остаётся как есть; конфликтов не добавляем.

- `custom`: панель владеет `awg*`.
- `firmware`: панель только обнаруживает живые `nwg*` (`wg show dump`), берёт
  endpoint/allowed; свой демон не поднимает; для маршрутов использует
  имя `nwg*`.

### 2. Движок AWG на OpenWrt

- **Приоритет — ядро.** Если `kmod-amneziawg` доступен (`/sys/module/amneziawg`)
  и принимает параметры профиля AWG, панель конфигурирует ядро
  (`ip`/`awg set`), своего демона нет. Для ядерного `awg*` пир читается из
  `awg show dump` (amneziawg-tools), если UAPI-сокета нет; `wg` к `awg*` не
  применяется. Совместимость определяется пробой, не версией: `awg set
  <iface> ...`; при `EINVAL`/`EOPNOTSUPP` — «ядро не поддерживает требуемый
  профиль AWG» → userspace (если артефакт есть) или явная ошибка со списком
  неподдержанных параметров. Версия kmod — только диагностика, в порядке
  `/sys/module/amneziawg/version` → `modinfo -F version amneziawg` → версия
  пакета (`opkg status kmod-amneziawg` / `apk info -v`) → `unknown`; таблицы
  «строка → версии AWG» нет.
- **Userspace — `awgtun-cli 0.12.0`.** Готовый Rust-движок AmneziaWG
  2.0/3.0/3.1 (форк `boringtun`, BSD-3, Rust ≥ 1.97). UAPI совместим с
  `amneziawg-go`, Jc/Jmin/Jmax, S1..S4, H1..H4, I1..I5, random trailers,
  content padding. Своего криптокода не пишем.
  - Источник: бинарник только в `github.com/AYastrebov/awgtun`, тег `v0.12.0`
    (crate `awgtun-cli` в подпапке); на crates.io есть только библиотека
    `mirage-awgtun 0.12.0`. Сборка из git-тега с фиксированным rev.
  - Foreground: `-f`/`--foreground` (`awgtun-cli/src/main.rs:38-42`); без него
    `Daemonize::execute()` (`main.rs:127-165`). Панель ВСЕГДА запускает с `-f`
    под своим супервизором.
  - `--disable-drop-privileges` (env `WG_SUDO`, `main.rs:74-78`): без него
    после инициализации вызывается `drop_privileges()` (`main.rs:192-198`) и
    fwmark/policy-routing невозможен — панель передаёт флаг всегда.
  - Сокет жёстко `/var/run/wireguard/<iface>.sock`
    (`awgtun/src/device/api.rs:20,43`), флага `--socket` нет (альтернатива —
    `--uapi-fd`, env `WG_UAPI_FD`). Путь в панели резолвится одной функцией по
    движку: `amneziawg-go` → `/var/run/amneziawg/<iface>.sock`, `awgtun-cli`
    → `/var/run/wireguard/<iface>.sock`; эта функция используется ВСЕМИ
    чтениями UAPI-сокета (см. задачу 2.4 за полным списком файлов), без
    дублирования пути.
  - Конфиг-файл не читает: только UAPI `get=1`/`set=1`, ключи snake_case,
    значения hex. Покрыты `i1..i5`, `header_protection_key`,
    `content_padding_addition`, `rekey_after_time`, `rekey_timeout`,
    `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts`,
    `random_trailers`, `disable_cookies` (`api.rs:218-246`); per-peer
    `persistent_keepalive_interval` (диапазон `lo-hi`, `api.rs:426`). Панель
    пишет obf-параметры в UAPI напрямую, конвертируя CamelCase/base64 из
    профиля.
  - Версия движка читается из `awgtun-cli --version` (Go buildinfo у него нет);
    для пина v0.12.0 `awg3_supported = true` в `engine()`.
  - `engine().supported` = `arm64|arm|mipsle`; big-endian `mips` → явная ошибка
    «движок недоступен для <arch>» (артефакт под mips не собирается).
  - Сборка под aarch64/armv7/mipsel (musl); доступность конкретной арки
    доказывается артефактом сборки (задача 2.4, CI собирает все три арки).
    Отсутствие артефакта — явная ошибка «движок недоступен для <arch>», не
    тихий переход. mipsel-сборка проверена фактически (dev-профиль):
    `cargo +nightly build -Z build-std=std,core,alloc --target
    mipsel-unknown-linux-musl --bin awgtun-cli` → exit 0, ELF 32-bit MIPS32
    rel2 musl, `ring` собрался C-путём. Release и рантайм на mips — НЕ
    проверены.
- Отсутствие движка — явная ошибка в статусе. Инструмент чтения выбирается по
  семейству интерфейса: `nwg*` → `wg show dump`, ядерный `awg*` →
  `awg show dump`; нет нужного инструмента в PATH — явная ошибка «инструмент
  <name> не найден», без fallback на другой инструмент и без молчаливого
  пустого списка.
- **Пакеты панель не ставит.** В официальном фиде OpenWrt amneziawg-пакетов
  нет; `awg` (amneziawg-tools) и `kmod-amneziawg` приходят из сторонних сборок
  под конкретную версию OpenWrt и target/subtarget
  (github.com/Slava-Shchipunov/awg-openwrt). При их отсутствии — явная ошибка
  с указанием нужного пакета. Набор версий AWG зависит от версии OpenWrt
  (AWG 3.1 — 24.10.8+/25.12.5+, не везде).

### 3. Списки маршрутизации и подключений

Поведение `custom` (файлы панели, `list:*`/`geosite:`) сохраняется. Режим
`firmware` (фаза 2) читает/применяет политики прошивки. Реализация — после
зелёного OpenWrt.

### 4. Границы режимов

- `firmware_interfaces` в API — только `nwg*`. На OpenWrt список пуст;
  собственные `awg*` панели туда не попадают.
- Автоматическая перепривязка профиля к найденному устройству НЕ делается.
  `adopt()`/`Adoption` удаляются (мёртвый код, конфликт с безопасной
  миграцией); выбор `nwg*` — только явный шаг в UI (задача 3.1), матч по имени.
- `nwg*` не является физическим WAN: общий предикат `is_vpn_iface` для
  `awg`/`nwg` в местах, где сейчас исключается только `awg`:
  `client/wan.rs`, `kernel/inventory.rs`, `kernel/plan.rs:134` (`valid_wan`),
  `kernel/handoff.rs:1563`, `kernel/legacy_watchdog.rs:109`. Иначе на Keenetic
  правило «endpoint через WAN» уводит трафик в тот же туннель.
- `deploy.rs` в предикат НЕ входит: это валидатор host-имени `wgN`/`awgN` для
  `[Interface]`, а не классификатор «физический WAN vs VPN».
- Управление СВОИМ движком остаётся awg-only намеренно: `launcher.rs`,
  `receipt.rs`, `removal.rs`, `transport.rs`, `speedtest.rs`,
  `panel/src/trace/awg.rs` — `nwg*` туда не передаётся.

### 5. Совместимость и миграция

- Новых обязательных полей нет; миграций нет.
- Прод-роутер не меняется до явного выбора `nwg*` в UI.
- Удаляются мёртвый `adopt` и дубли `strip_prefix("nwg")` в `trace`.

## Trade-offs

- Ядерный путь экономит силы и совпадает с прошивкой; userspace — только там,
  где ядро недоступно и архитектура поддерживается.
- `awgtun-cli` вместо своего слоя обфускации — не пишем и не форкаем
  handshake-типы; апстрим активен (BSD-3).
- `firmware`-режим не трогает прод-роутер до явного выбора туннеля.

## Открытые вопросы

- Размер `awgtun-cli` в фиде для aarch64/armv7/mipsel musl.
