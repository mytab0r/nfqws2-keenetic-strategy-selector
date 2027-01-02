# Модель данных (живой дизайн)

Форматы состояния панели и их владельцы в коде. Изменение формата `awg.json`
или публичного API — только через change-план и запись в `CHANGELOG.md`
(AGENTS.md §5). Сверено с кодом: `rust/awg-profile/src/lib.rs`,
`rust/awg-profile/src/conf.rs`, `rust/awg-rules/src/model.rs`,
`rust/awg-rules/src/identity.rs`, `rust/awg-rules/src/policy.rs`,
`rust/awg-rules/src/transfer.rs`, `rust/awg-rules/src/kernel/plan.rs`,
`rust/store/src/lib.rs`, `rust/config/src/paths.rs`.

## 1. Хранилище и пути

- Каталог данных панели: Entware `/opt/etc/nfqws2-strategy`, OpenWrt
  `/etc/nfqws2-strategy` (`Resolver`, `Key::DataDir` в `rust/config/src/paths.rs`).
- Запись — только через `nfqws2_store::Store`/`ConfigFile`: временный файл +
  атомарная замена, межпроцессная блокировка в `<data>/.store` (каталог `0700`).
  Имена файлов валидируются (`valid_name`), симлинки в путях запрещены.
- Runtime-состояние (receipts, журналы, локальные доказательства владения)
  лежит в `<data>/.store/runtime` (`Store::private_runtime_dir`,
  `read_runtime`/`save_runtime_bounded`) и исключено из переносимых бэкапов.
- `awg.json` объявлен как `ConfigFile<Value>` в `rust/awg-profile/src/lib.rs`
  (валидация, миграция старого одиночного формата, защищённая запись).
- Данные роутера (`awg*.json`, `store*.json`, дампы) в git не коммитятся
  (C3/C16).

## 2. `awg.json`

Корневой JSON-документ состояния AWG. Минимальный валидный вид по умолчанию:
`{"active_id":"awg0","servers":[{"id":"awg0","name":"","config":{...}}]}`.
Серверы с пустым списком допустимы только при наличии объекта `routing` и
непустого массива `pending_rules`.

| Поле | Тип | Смысл |
|---|---|---|
| `active_id` | string | id выбранного сервера; при отсутствии/неизвестном берётся первый |
| `servers[]` | array | профили-подключения, `id` уникальны |
| `servers[].id`, `servers[].name` | string | стабильный id (`awgN` или `awg-<slug>`), отображаемое имя |
| `servers[].config` | object | конфигурация профиля (см. ниже) |
| `servers[].applied_config` | object/null | снимок применённой конфигурации (опционально) |
| `routing` | object | общие настройки маршрутизации (без зон): `mode`, `mtu`, `killswitch`, `domain_source`, `sni_routing`, `trace_enabled`, `active=false` |
| `pending_rules[]` | array | зоны `waiting_for_connection=true`, ждущие доступного туннеля |
| `routing_revision` | u64 | монотонная ревизия политики, растёт при каждой записи `policy::write`/`save_settings` |
| `connection_refs` | object | `{id: Ref}` — публичные снимки подключений, на которые ссылаются правила, но которых нет в `servers` |
| `rust_static_routing` | object | отпечаток владения ядерной маршрутизацией: `targets`, `committed_targets`, `revision`, `pending_commit`, `boot`, `disabled_replacements`, `warning` (сверяется с receipt) |
| `rust_managed` и др. | — | флаги совместимости/владения, встречающиеся в документах Go-эпохи |

### 2.1 `servers[].config`

Базовые поля (`conf::base`): `enabled`, `protocol` (`""|"awg"|"wireguard"`),
`protocol_version`, `traffic_obfuscation`, `install` (`""|"apt"|"userspace"|"imported"`),
`interface`, `client_iface`, `private_key`, `public_key`, `listen_port`, `address`,
`subnet`, `mtu`, `dns`, `wan_iface`, `endpoint`, `deployed_at`.
Поля `private_key`, `psk`/`preshared_key`, `header_protection_key` и пароли
`conn` — секреты: не логируются, не попадают в отчёты и git (C1).

| Группа | Поля | Смысл |
|---|---|---|
| `conn` | `host`, `port`, `user`, `auth_kind`, `known_key` | доступ к удалённому роутеру для деплоя (пароль — секрет) |
| `obf` | `jc`, `jmin`, `jmax`, `s1`..`s4`, `h1`..`h4`, `i1`..`i5`, `header_protection_key`, `content_padding_addition`, таймауты/флаги AWG | параметры обфускации AmneziaWG |
| `peers[]` | `id`, `name`, `is_router`, `public_key`, `private_key`, `psk`, `address`, `allowed_ips`, `keepalive`, `keepalive_range` | пиры; ровно один роутер-пир (`is_router` или `client.peer_id`) с приватным ключом |
| `client` | `enabled`, `peer_id`, `standby`, `double_tunnel_mode`, `mode`, … | локальный клиент/резервный туннель; `standby` не поднимается без demand |
| `routing` | `mode`, `zones[]`, `mtu`, `killswitch`, `domain_source`, `sni_routing`, `trace_enabled`, `active` | зоны профиля + флаг активности; `active=true` допустим только у владельца политики (D1) |

### 2.2 Зоны и политика (`rust/awg-rules/src/model.rs`)

`Routing` — `mode` (`zones`/`full`/`off`), `zones[]`, общие настройки.
`Zone`: `name`, `tunnel_id`, `fallback_tunnel_ids[]`, `order`, `route`
(`direct`/`tunnel`), `mode` (`include`/`exclude`), `domains[]`, `include_subdomains`,
`ips[]`, `source_ips[]`, `enabled`, `waiting_for_connection`.
`Zone::normalize` выводит `route`/`mode` по умолчанию и чистит дубли резервов.
Зоны с `waiting_for_connection` хранятся в `pending_rules`, остальные — в
`servers[].config.routing.zones` своего туннеля. `policy::write` —
единственная точка записи: распределяет зоны по `tunnel_id`, переносит
ссылки на отсутствующие серверы в `connection_refs`, обновляет `routing_revision`.

`connection_refs[id]` (`Ref`): `ref` (=id), `label`, `endpoint`,
`client_iface`, `protocol` (`wireguard` или `awg/<версия>`), `server_public_key`,
`fingerprint` (16 байт SHA-256 от `protocol\0endpoint\0public_key\0client_iface`).
Валидация: `Ref::validate` и `Document::validate` (ссылки зон должны
существовать в `connections`/серверах).

### 2.3 Переносимый документ политики (`transfer.rs`)

Формат `{"format":"nfqws2-strategy-routing","version":1,"routing":…,"connections":[Ref],"warnings":[…]}`,
лимит 2 МиБ. `export`/`import`/`preview` используются для резервных копий и
переноса; при экспорте раскрываются ссылки `list:`, `geosite:`, `geoip:` и
вложенные префиксы запрещаются.

## 3. Receipts

### 3.1 Маршрутизация ядра — `awg-static-ipv4.json`

Runtime-документ (`<data>/.store/runtime/awg-static-ipv4.json`), читается и
пишется `rust/awg-rules/src/kernel.rs` + `kernel/journal.rs` + `kernel/plan.rs`.
Это журнал намерений и владения правилами; сверяется с `rust_static_routing`
в `awg.json` и ревизией `routing_revision` (D1/D3/D4).

- `Journal`: снимок `boot`, текущее `installed`, подтверждённое `committed`,
  очередь `preparing` (ограничена `LEGACY_PREPARATIONS + 1`), предупреждение по
  пропущенным зонам/туннелям; валидация структуры при чтении.
- `Plan` (снимок состояния): `revision`, `targets: {iface: {id, public_key, mtu}}`,
  `prefixes` (по семействам), `selected`/`reserves`/`scoped` (выбор основного и
  резервных туннелей, привязки), `marks`/`scoped_slots` (fwmark/таблицы RPDB),
  `source_ranges`, `packed`, `permanent_fences`, `temporary_stops`,
  `killswitch`, `firewall`/`fw4_zone`, `mss`, `dns`/`dns_bridges`, `learned`,
  `offline`, поля совместимости Go (`legacy_full`, `legacy_scope`, `go_ipv4`, …).
- Правило: при существующем `rust_static_routing` флаг `config.routing.active=true`
  допустим только у профилей из `targets`/`committed_targets`/`disabled_replacements`
  (D1); рассогласование — повод для самолечения, а не для отказа операций.

### 3.2 Локальный движок — `<socket>.n2s-native.json`

`rust/awg-profile/src/client/linux/receipt.rs`: receipt владения
foreground-процессом (`Receipt { version, boot, id, iface, config_hash,
keys_hash, pid, started, executable(dev,ino), ifindex, socket, nested }`).
Хранится рядом с UAPI-сокетом, читается с `O_NOFOLLOW`, ограничением размера и
проверкой владельца/прав; подтверждает, что процесс и сокет принадлежат текущей
загрузке и панели.

## 4. Прочие состояния панели

- `store*.json`, списки/записи `data.rs`, `runs` — файлы через `Store`
  (совместимость с данными Go-панели; бэкапы SLBAK1 — `rust/backup`).
- Снимок источников правил (`sources.rs`), история обнаруженных доменов
  (`awg-rules/src/discoveries.rs`), настройки DNS/маршрутов — runtime-документы
  через `read_runtime`.
- Состояние OpenWrt DNS — транзакционное владение UCI-опциями
  (`rust/openwrt-dns`).
- **Проектируемое (ещё не в коде):** журнал лечения `<data>/var/doctor/<ts>/`
  и `journal.jsonl` из `openspec/changes/rust-awg-selfheal/design.md`.
- **Прокси-подключения:** `<data>/proxy.json` (конфиг, 0600, атомарная запись),
  `<data>/proxy-state.json` (состояние процесса `n2s-proxy`, 0600),
  `<data>/proxy-subscriptions.json` (подписки, 0600). Владелец —
  `rust/panel/src/proxy.rs` (API `/api/proxy/*`); крейт `nfqws2-proxy`
  читает/пишет конфиг и состояние. Секреты в URI маскируются (`***`).

## 4.1 `<data>/modules.json` (реестр модулей)

Флаги включённости модулей, владелец — `rust/panel/src/modules/storage.rs`
(`ModulesState`), запись через `Store::transaction` (tmp + rename), режим
`0600`. Отсутствие файла (или модуля в нём) = модуль включён.

```json
{"modules": {"proxy": true, "trace": false}}
```

| Поле | Тип | Смысл |
|---|---|---|
| `modules` | object | `{id модуля: bool}` — флаг включённости |

`ENGINE_MODULES` (`awgtun-cli`): отключение исключает
userspace-движок AWG из выбора (`Runtime::engine_for`). API: `GET /api/modules`,
`POST /api/modules/{id}/install`, `/update`, `/enabled` (`rust/panel/src/modules/http.rs`).
`awg.json` этим файлом не меняется.

## 5. Инварианты и совместимость

- Go→Rust: формат `awg.json` читается и пишется совместимо; legacy одиночный
  документ нормализуется при чтении; Go-термины и старые поля сохраняются,
  пока не удалены отдельным change-планом.
- Секреты в документах допустимы только в `awg.json`/защищённых файлах данных
  и никогда не возвращаются в API в открытом виде (redacted view, `view.rs`).
- Изменение структуры `awg.json`, receipt или формата transfer-документа
  требует: change-план + `CHANGELOG.md` + обновление этого файла и тестов.
