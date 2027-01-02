# Архитектура системы (живой дизайн)

Постоянная документация дизайна, не привязанная к одному change. Обновляется в
том же PR, что и код, если меняется структура. Карта путей и тестов —
`openspec/design/map.md`; форматы данных — `openspec/design/data-model.md`.

## 1. Контекст (C4, уровень системы)

```mermaid
flowchart LR
  user["Браузер / API-клиент"] -->|HTTP, cookie/PAM| panel["Панель nfqws2-strategy<br/>rust/panel (axum)"]
  panel -->|файлы состояния в каталоге данных| data["Данные панели<br/>awg.json, store*.json, .store/runtime"]
  panel -->|команды через Runner| os["ОС роутера<br/>ip, nft/fw4, iptables, wg, awg, hooks"]
  panel -->|foreground-процесс + UAPI-сокет| engine["userspace-движок AWG<br/>awgtun-cli (Rust)"]
  fw["Прошивка Keenetic<br/>nwg* туннели и политики"] --> os
  panel -. читает wg show dump .-> fw
  ext["Внешние бинарники<br/>nfqws2, n2s-proxy"] --> panel
  panel -->|SSH| remote["Удалённый роутер<br/>деплой профилей"]
  ci["GitHub Actions + раннер на proxmox"] -->|сборка, тесты, релиз| panel
```

## 2. Компоненты (C4, уровень контейнеров/компонентов)

```mermaid
flowchart TB
  subgraph panel["rust/panel — nfqws2-strategy (bin)"]
    http["http, auth-сессии<br/>assets (UI)"]
    api_awg["awg_profiles, awg_rules"]
    api_engine["engine (lifecycle, bypass, automation, package)"]
    api_net["dns/dnsserver, geo, trace, blockcheck, runs, tgws, settings, backup, blobs, portforward, arpblock, socks5"]
  end
  subgraph support["Крейты поддержки"]
    cfg["config (nfqws2-config)<br/>пути, платформы, разбор конфигов"]
    store["store (nfqws2-store)<br/>атомарные JSON + блокировки"]
    cmd["router-command (nfqws2-router-command)<br/>Runner, System"]
    auth["auth (nfqws2-auth)"]
    mon["monitor, core (nfqws2-monitor, nfqws2-core)"]
    misc["dns, openwrt-dns, geo, runs, service-strategies,<br/>tgws*, tls-*, blobs, backup, tools, trace, sysinfo, router-ssh"]
  end
  subgraph awg["AWG-слой"]
    prof["awg-profile (nfqws2-awg-profile)<br/>профиль, client, deploy, firmware, kernel, runtime"]
    rules["awg-rules (nfqws2-awg-rules)<br/>policy, transfer, kernel, discoveries"]
  end
  panel --> cfg & store & cmd & auth & mon & misc
  api_awg --> prof
  api_awg --> rules
  api_engine --> prof
  prof --> cmd & store & cfg
  rules --> cmd & store & cfg & prof
```

Крейты (все — члены workspace `rust/`, имена пакетов — в `Cargo.toml`):

| Каталог | Пакет | Ответственность |
|---|---|---|
| `rust/panel` | `nfqws2-strategy` | HTTP API (axum), встраивание UI, маршруты подсистем, фичи `compact`/`embedded-*` |
| `rust/awg-profile` | `nfqws2-awg-profile` | профиль AWG (`conf.rs`, `peers.rs`, `view.rs`), локальный/удалённый клиент и супервизор (`client/`), деплой (`deploy/`), прошивочные `nwg*` (`firmware.rs`), ядро (`kernel.rs`), runtime-счётчики (`runtime.rs`) |
| `rust/awg-rules` | `nfqws2-awg-rules` | переносимая политика маршрутизации (`model.rs`, `policy.rs`, `transfer.rs`), ядро правил и receipt (`kernel.rs`, `kernel/plan.rs`, `kernel/journal.rs`), наблюдения (`observed.rs`, `discoveries.rs`) |
| `rust/store` | `nfqws2-store` | атомарная запись JSON, межпроцессные блокировки, `ConfigFile`, защищённые документы, runtime-файлы |
| `rust/config` | `nfqws2-config` | пути Entware/OpenWrt, `platform(root)`/`Firmware`, runtime-конфиг, разбор shell-конфигов |
| `rust/router-command` | `nfqws2-router-command` | трейт `Runner` (в т.ч. подставной в тестах), `System` |
| `rust/core` | `nfqws2-core` | измерения procfs (CPU, память, uptime) |
| `rust/proxy` | `nfqws2-proxy` | чистый Rust-клиент VLESS (TLS/REALITY), Trojan, Shadowsocks AEAD, Hysteria2; входящие SOCKS5/HTTP CONNECT, TPROXY 7893; бинар `n2s-proxy` |
| `rust/monitor` | `nfqws2-monitor` | журналы, соседи, сеть, система, хранилище |
| `rust/dns` | `nfqws2-dns` | ограниченный DNS-кеш, wire-формат |
| `rust/openwrt-dns` | `nfqws2-openwrt-dns` | транзакционное владение DNS-опциями OpenWrt через UCI |
| `rust/geo` | `nfqws2-geo` | разбор GeoIP/GeoSite и CLI |
| `rust/runs` | `nfqws2-runs` | сохранённые отчёты прогонов и их агрегация |
| `rust/service-strategies` | `nfqws2-strategies` | компиляция профилей NFQWS2 по сервисам/зонам без I/O |
| `rust/blockcheck` | `nfqws2-blockcheck` | пробы BlockCheck, firewall-помощник |
| `rust/auth` | `nfqws2-auth` | аккаунты, пароли, сессии против баз роутера |
| `rust/backup` | `nfqws2-backup` | архивы SLBAK1 (совместимость с Go) |
| `rust/blobs` | `nfqws2-blobs` | архивы и TLS-блоки для blobs |
| `rust/tgws`, `rust/tgws-config`, `rust/tgws-transport` | `nfqws2-tgws*` | Telegram MTProto/SOCKS5 WS-транспорт, конфиг, пул |
| `rust/tls-record`, `rust/tls-roots` | `nfqws2-tls-*` | валидация TLS-записей/сертификатов корней |
| `rust/router-ssh` | `router-ssh` | клиент SSH для деплоя/диагностики |
| `rust/tools` | `nfqws2-tools` | общий мультибинарник (symlink-диспетчер) |
| `rust/trace` | `nfqws2-trace` | трассировка устройств, потоков, AWG-пакетов |
| `rust/sysinfo` | `nfqws2-sysinfo` | CLI-вывод `SystemStats` |

## 3. Границы движков

| Движок / слой | Статус в коде | Владелец интерфейсов | Как панель взаимодействует | Где код |
|---|---|---|---|---|
| **Нативный Keenetic (прошивка)** | реализован детект/чтение | прошивка владеет `nwg*` и политиками; по умолчанию `iface_source = firmware` | discovery `nwg*` через `wg show <iface> dump`, чтение peer/счётчиков; свой демон для `nwg*` не поднимает; политики прошивки не трогает | `rust/awg-profile/src/firmware.rs`, `rust/awg-profile/src/runtime.rs`, `rust/config/src/paths.rs` |
| **userspace AWG (`amneziawg-go`)** | удалён из поставки | — | чужой запущенный процесс находит и останавливает доктор (`awg.engine.foreign_go`) | `rust/awg-profile/src/doctor.rs` |
| **Ядро `kmod-amneziawg`** | частично (фаза OpenWrt) | ядро держит `awg*`, инструмент `awg`/`amneziawg-tools` | выбор по `/sys/module/amneziawg`; совместимость — пробой `awg setconf` (`EINVAL`/`EOPNOTSUPP` → userspace или явная ошибка); версия только для диагностики | `rust/awg-profile/src/kernel.rs`, `rust/awg-profile/src/client/linux.rs`; решения — `openspec/changes/rust-awg-openwrt/design.md` |
| **`awgtun-cli` (Rust)** | движок по умолчанию (`engine = rust-userspace`) | панель запускает foreground-процесс на `awg*`; UAPI-сокет `/var/run/wireguard` через симлинк на `/var/run/amneziawg` | `client/linux.rs` + launcher + receipt; `WG_SUDO=true` отключает сброс привилегий | `rust/awg-profile/src/client/linux.rs`, `client/linux/launcher.rs`, `client/linux/receipt.rs` |
| **mihomo** | удалён из поставки | внешний Go-бинарь; удалён (`rust/mihomo`, `/api/mihomo/*`); протоколы перенесены в `nfqws2-proxy` | исторически планировался в `openspec/changes/mihomo-rust/` (каталог не создан); код удалён change `rust-multiprotocol` | — |
| **n2s-proxy** | реализован (`rust/proxy`) | VLESS (TLS/REALITY), Trojan, Shadowsocks AEAD, Hysteria2; SOCKS5/HTTP inbound, TPROXY 7893; панель через API `/api/proxy/*` и файлы состояния | `rust/proxy/`, `rust/panel/src/proxy.rs`, `openspec/changes/rust-multiprotocol/` | — |
| **NFQWS2** | внешний демон | предоставляется установкой роутера | панель генерирует конфиг/стратегии и управляет жизненным циклом | `rust/panel/src/engine/`, `rust/service-strategies/` |

Правило границы: панель — единственный владелец своего состояния; внешние
движки — процессы с явным контрактом; ошибка конфигурации — явный отказ без
тихого переключения режима.

## 4. Маршрутизация и данные

- Политика зон хранится в `awg.json` (`routing`, `pending_rules`,
  `connection_refs`, `routing_revision`), см. `openspec/design/data-model.md`.
- `rust/awg-rules/src/policy.rs` — единственная запись политики: распределяет
  зоны по серверам, обновляет `connection_refs` и ревизию.
- `rust/awg-rules/src/transfer.rs` — экспорт/импорт политики переносимым
  документом формата `nfqws2-strategy-routing` v1 (для резервных копий/переноса).
- `rust/awg-rules/src/kernel.rs` — план установки (`Plan`, `Target`), журнал и
  receipt `awg-static-ipv4.json` в `.store/runtime`, хуки/таблицы `ip rule`/`nft`/fw4.
- `rust/awg-rules/src/discoveries.rs`, `observed.rs` — обнаруженные домены и
  наблюдения; `sources.rs` — снимок раскрытых `list:`/`geosite:`/`geoip:`.
- Гео-раскрытие и сканирование — `rust/panel/src/engine/` и `rust/geo`.

## 4.1 Реестр модулей

Модули панели — compile-time дескрипторы в `rust/panel/src/modules/registry.rs`
(`Module`, `ModuleKind`, `REGISTRY`), подключены в `rust/panel/src/main.rs` и
`http.rs`; change-план — `openspec/changes/module-registry/design.md`.

- `ModuleKind` — `Binary` (внешний бинарный демон: `proxy`/`n2s-proxy`, `awgtun-cli`) и `Package`
  (опциональные пакеты фида: `trace`, `tgws`, `geo`).
  Поля дескриптора: `id`, `title`, `kind`, `binary`, `paths` (whitelist
  `TRUSTED_PATHS`), `version_args`/`version_parser`, `feed_package`,
  `release_asset`, `build_resource`, `daemon`; инварианты — `registry_is_valid`,
  согласованность с `scripts/build-compact-feed.py` — `scripts/test_module_registry.py`.
- Детект (`modules/state.rs`): поиск бинаря только в `paths`, `check_elf`,
  проба версии с таймаутом 2 с или версия пакета (`opkg`/`apk`), состояния
  `absent|ready|disabled|update_available|unknown|error`; `Package`
  детектируется по исполнителю `modules/<id>/nfqws2-<id>`.
- API (`modules/http.rs`, `packages.rs`): `GET /api/modules` (поле `modules` +
  совместимое `packages`), `POST /api/modules/{id}/install`
  (`{"source":"feed"|"build"|"release"}`), `POST /api/modules/{id}/update`,
  `POST /api/modules/{id}/enabled`. Файловая установка —
  `modules/install.rs` (SHA256, static ELF, лимит 64 МБ, `.prev-<ts>` и откат,
  проверка свободного места); фидовая — через `packages::find_manager`.
- Флаг включённости хранится в `<data>/modules.json` (`modules/storage.rs`);
  отключение модуля движка исключает userspace-движок из `Runtime::engine_for`, отключение proxy останавливает процесс `n2s-proxy`. UI — секция «Модули» на вкладке
  «Система» (`frontend/src/features/modules/Modules.tsx`).

## 5. Потоки и границы отказоустойчивости

- **Данные:** только через `nfqws2-store` (атомарно, с блокировкой); runtime-
  файлы (receipts, журналы) изолированы в `<data>/.store/runtime` и не входят в
  переносимые бэкапы.
- **Команды ОС:** только через `nfqws2-router-command::Runner`; тесты
  подставляют свой `Runner`, а не запускают роутерные утилиты.
- **Секреты:** ключи/пароли не попадают в логи, trace, evidence, issues;
  диагностика оперирует именами, id и хешами.
- **Платформа:** определение Entware/OpenWrt и семейства прошивки — в
  `rust/config/src/paths.rs` (`platform(root)`), пути не хардкодятся по коду.
- **Дизайн-изменения:** структура, границы движков и форматы меняются только
  через change-план с обновлением этого файла и/или `data-model.md`.
