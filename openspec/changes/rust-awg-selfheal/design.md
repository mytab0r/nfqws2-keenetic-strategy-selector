# Design: doctor, merge, engine selection

## 0. Общие принципы

- **Инвариант вместо запрета.** Сегодня проверки-«гейты» отказывают операции,
  если данные не соответствуют ожиданиям (`standalone_ex`,
  `pause_acceleration`, `hooks/transport.rs`). Правильная реакция — сначала
  привести данные в норму, и только если это невозможно — отказать с
  объяснением.
- **Один владелец данных.** Все лечения идут под тем же эксклюзивным локом
  каталога данных, что и запись `awg.json`; второй экземпляр панели лечить
  не может (только сообщить).
- **Dry-run по умолчанию.** Детект — всегда и бесплатно. Лечение — только с
  явным `apply` (API/кнопка) либо по списку `auto` (только идемпотентные и
  обратимые проверки).
- **Обратимость.** Перед любым лечением — копия затронутых файлов в
  `<data>/var/doctor/<YYYYmmdd-HHMMSS>/`, запись в `<data>/var/doctor/journal.jsonl`
  (`ts`, `check`, `action`, `before`, `after`, `backup`).
- **Секреты не логируются.** Диагностика и журнал не содержат приватных ключей,
  preshared-key и паролей; в отчёт попадают только имена, id и хеши.

## 1. Doctor: реестр проверок

Новый модуль `rust/awg-profile/src/doctor/` (+ wiring в `panel/src/doctor.rs`,
маршруты `/api/system/doctor`). Проверка — это структура:

```rust
struct Check {
    id: &'static str,            // "awg.receipt.stray_active"
    title: &'static str,
    severity: Severity,          // Info | Warn | Blocking
    auto: bool,                  // можно ли лечить без подтверждения
    detect(&Host) -> Finding,    // что именно не так (структурно, без секретов)
    heal(&Host, apply: bool) -> Outcome,
}
```

`Host` — тонкий фасад над существующими слоями (чтение `awg.json` через
`nfqws2_store`, `router_command::Runner`, `awg_rules::kernel`), чтобы проверки
тестировались на подставном раннере, как остальные тесты `awg-profile`/`awg-rules`.

### 1.1 Матрица проверок

| ID | Инвариант | Сейчас | Лечение | auto |
|---|---|---|---|---|
| `awg.receipt.stray_active` | при существующем `rust_static_routing` флаг `config.routing.active=true` допустим только у профилей из `targets`/`committed_targets`/`disabled_replacements` | `standalone_ex` отказывает всем (`client.rs:576`) | сбросить лишние в `false`, выставить `true` целям с включёнными зонами; путь — `awg_rules::policy::write` | да |
| `awg.receipt.dangling_target` | каждый id из `targets` существует в `servers` | молча | удалить из receipt, отчёт | нет |
| `awg.address.panel_collision` | адреса `peers[0].address` уникальны среди профилей | отказ движка | переаллоцировать дубликат из пула | нет |
| `awg.address.foreign_owner` | адрес профиля не занят чужим интерфейсом (`nwg*`, чужой `awg*`) | `check_path` → «адрес туннеля уже занят или зарезервирован» (`client/linux.rs:78`) | не лечится автоматически: `Finding::AddressConflict{ iface, pubkey }` → предложить связывание (см. §2) или переаллокацию | нет |
| `awg.engine.foreign_go` | запущенный `amneziawg-go` не под супервизором панели | «управляющий процесс AWG» | по `adopt`: stop + `ip link del` + `rm socket` → поднять своим движком | нет |
| `awg.engine.orphan_socket` | сокет `/var/run/amneziawg/<if>.sock` без owner-маркера/процесса | движок падает на занятом сокете | удалить сокет и осиротевший `awgN` | да |
| `awg.rules.orphan_route` | fwmark-правила/таблицы, которых нет в receipt и в текущей политике | висячие правила после Go-панели (4070/700/4096…4108) | удалить только по receipt-разнице, с логом | нет |
| `rules.helper.stale` | `nfqws-strategy-bypass.sh` побайтно равен встроенному | отказ «Не подтверждены действующие правила NFQUEUE bypass» | перезаписать из встроенного `HELPER` | да |
| `accel.landmark.foreign_boot` | `awg-acceleration-state.json` чужого `boot_id`/не парсится | «Обнаружен журнал ускорения AWG…» | перенести в `var/quarantine/` (подтверждённый принцип из практики) | да |
| `nfqws.go_hooks` | в `netfilter.d` есть Go-хуки (`93-nfqws-dns.sh` и пр.) | мешают/дублируют | удалить в `var/quarantine/` (после проверки, что панель их не вызывает) | нет |
| `fs.temp_residue` | `.n2s-write-*`, `*.n2s-native.json` от несуществующих интерфейсов | мусор | удалить | да |
| `panel.duplicate` | два процесса/слушателя на каталоге данных (:8090 + :5356 от разных pid) | второй экземпляр ломает DNS-порт | отчёт; kill только по подтверждению | нет |
| `awg.active_id.dangling` | `active_id` существует и `enabled` | тихая деградация | отчёт + предложение | нет |
| `data.json.valid` | `awg.json` парсится | панель не поднимается | восстановление из последнего `.bak` | нет |

Правило приоритета: `Blocking` + `auto` лечатся на старте панели до
`restore_clients`; остальные — по требованию.

### 1.2 Точки вызова

- Старт панели: `detect(all)` → журнал; `heal(auto && Blocking)` до
  `restore_clients_with_routing_endpoint_launch` (`panel/src/awg_profiles.rs`).
- Провал восстановления клиента (`recovery_error`): `detect` по подсистеме
  (address/engine) — вместо ретрая «в пустоту».
- Периодически (60 с, только детект) — для дашборда.
- API: `GET /api/system/doctor` — отчёт; `POST /api/system/doctor/apply`
  `{ "checks": ["id"] | "all", "confirm": true }` — лечение с бэкапом.
- Отчёт попадает в `GET /api/diagnostics/report` (issue-autorepair).
- Логи: `[doctor] <id>: <finding> → <action>` (без секретов).

### 1.3 Как чинится конкретный инцидент 2026-12-20

`awg.receipt.stray_active` детектит профиль вне `targets` с `active=true`,
лечит нормализацией (то же, что делалось руками), плюс `standalone_ex` перестаёт
считать флаг вне политики блокирующим (уже правится в `client.rs`). Двойная
защита: данные нормализуются, и гейт не срабатывает на легитимном остатке.

## 2. Config merge (прошивка ↔ панель)

### 2.1 Идентичность

Профиль ↔ интерфейс прошивки связываются по `public_key` пира (первичный ключ);
фолбэк — `endpoint` host; адрес туннеля — только для диагностики конфликтов.
Связь хранится явно: `server.config.client.client_iface = "nwg6"` +
`server.config.firmware_link = { iface, peer_pubkey, linked_at }`.

### 2.2 Импорт (прошивка → панель)

- Источник полноты — `ndmc show running-config` блок `interface WireguardN`
  (там `wireguard asc …` — Jc/Jmin/Jmax, S1..S4, H1..H4, I1..I5), а не
  `wg show dump` (обфускации не отдаёт).
- Создаётся профиль: ключи/endpoint/обфускация/keepalive/MTU, `iface_source =
  firmware`, `client_iface = nwgN`, `enabled` = состояние интерфейса.
- Приватный ключ копируется в `awg.json` (файл уже его хранит), в логи/отчёты
  не попадает.

### 2.3 Экспорт (панель → прошивка)

- Только явным действием (`POST /api/awg2/firmware/export {server_id, confirm}`),
  никогда на старте.
- Шаги: проверка свободного адреса (§1.1 `awg.address.*`) → выбор свободного
  слота `WireguardN` (0..13, занятые берутся из `show running-config`) →
  транзакция `ndmc` (create interface + peer + address + allow-ips) → сверка
  `show running-config` до/после (сохраняется в журнал) → при ошибке rollback
  удалением созданного.
- Capability-проба перед экспортом: применить обф-параметры и прочитать назад;
  при отказе — «прошивка не поддерживает профиль AWG», экспорт не выполняется
  (профиль остаётся на Rust-движке).

### 2.4 Матрица конфликтов

| Ситуация | Действие |
|---|---|
| профиль панели и `nwgN` совпали по ключу | связать (`client_iface`), отчёт `linked` |
| тот же endpoint, другой ключ | конфликт `endpoint_conflict`, не менять |
| адрес совпал, ключи разные | `address_conflict` (кейс 10.77.16.137 / nwg4), предложить переаллокацию |
| профиль есть, на роутере нет | предложить экспорт (не выполнять сам) |
| `nwgN` есть, профиля нет | предложить импорт (список в UI) |
| `nwgN` down и без трафика | пометить `dormant_candidate`, не трогать |

### 2.5 Пул адресов

Аллокатор: подсеть профиля `/24`; свободные адреса — вычитание занятых из
`ip -o addr show`, `show running-config` и адресов всех профилей. При
переаллокации — смена только адреса пира, ключи/endpoint не трогаются; бэкап
`awg.json` и перезапуск туннеля.

## 3. Engine selection и отказ от Go

### 3.1 Приоритет движков

`engine_order` в настройках, по умолчанию:
- новая установка: `["firmware", "awgtun"]`;
- существующая с `amneziawg-go`: `["firmware", "awgtun", "amneziawg-go"]`.

Семантика: `firmware` — интерфейс прошивки/ядра (Keenetic `nwg*`, OpenWrt
`kmod-amneziawg`); `awgtun` — `awgtun-cli` (Rust, UAPI-совместим с go,
см. `rust-awg-openwrt/design.md` §2); `amneziawg-go` — только пока разрешён.

**Capability-проба, а не таблица версий.** Для `firmware`/ядра: применить
параметры профиля (Jc…H4/I1…I5) и прочитать назад; `EINVAL`/`EOPNOTSUPP` →
«не поддерживает» → следующий движок. Результат пробы кэшируется по
(платформа, версия прошивки/модуля, набор параметров).

### 3.2 Удаление Go (стадии)

- **G1. Поглощение.** Панель обнаруживает Go-движок вне супервизора
  (`awg.engine.foreign_go`), умеет `adopt`: остановить, `ip link del`, удалить
  сокет, поднять своим движком. Без `adopt` — только отчёт.
- **G2. Движок по умолчанию.** `awgtun-cli` в фиде под mipsel (Entware/Keenetic)
  и под целевые арх OpenWrt; панель не стартует `amneziawg-go`, если he не
  включён явно.
- **G3. Выпиливание из поставки.** `packaging/install.sh`: удалить бинарь
  `amneziawg-go`, его сокеты и Go-хуки; бэкап в `/opt/root/pre-rust-*`;
  пользовательские туннели и настройки не трогать.
- **G4. Выпиливание из кода.** Удалить ветки запуска `amneziawg-go` из
  `awg-profile/src/client/linux/launcher.rs` и связанные тесты; оставить
  read-only детектор foreign-движка для миграции.
- **G5. Проверка.** qemu-стенд OpenWrt (ядро/`awgtun`), живой Keenetic — только
  по команде владельца.

## 4. Риски и как они снимаются

- **Лечение ломает данные.** Только идемпотентные лечения в `auto`; всё
  остальное — по подтверждению; перед любым — бэкап и журнал;
  `heal(apply=false)` всегда доступен.
- **Гонка с другим экземпляром панели.** Лечения под тем же локом данных;
  `panel.duplicate` — отчёт, не лечение.
- **Прошивка не принимает параметры.** Capability-проба до экспорта, откат
  созданного слотового интерфейса.
- **Утечка секретов в отчёт.** Явный allowlist полей; тест, который проверяет,
  что журнал/отчёт не содержат `private_key`, `preshared`, `password`.
- **Совместимость.** Формат `awg.json` не меняется там, где не нужно:
  `firmware_link` — аддитивное поле; receipt-структура прежняя.
