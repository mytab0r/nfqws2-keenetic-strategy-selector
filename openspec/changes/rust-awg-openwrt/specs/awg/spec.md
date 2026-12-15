# Delta spec: AWG — источник интерфейсов и движок

## ADDED Requirements

### Requirement: Платформа и режим источника

Панель ДОЛЖНА определять платформу тремя состояниями:

- `keenetic` — есть `bin/ndmc` и `opt/bin/sh`;
- `openwrt` — есть `etc/openwrt_release` или `etc/rc.common`;
- `unknown` — иначе.

`iface_source` ДОЛЖЕН выводиться из платформы: `keenetic → firmware`,
`openwrt`/`unknown → custom`. Отдельного поля в профиле нет.
`GET /api/awg2` ДОЛЖЕН отдавать `platform` и `iface_source`.
Исключение: `router-command` проверяет `bin/ndmc`+`opt/bin/sh` для выбора
shell, а не для детекта платформы, и общий `platform(root)` не использует.
`nfqws2_config::platform(root)` живёт в `paths.rs` и реэкспортируется из
`nfqws2_config` (lib.rs).

#### Scenario: Keenetic
- **WHEN** в корне есть `bin/ndmc` и `opt/bin/sh`
- **THEN** `platform = "keenetic"`, `iface_source = "firmware"`.

#### Scenario: OpenWrt
- **WHEN** есть `etc/openwrt_release`, нет `bin/ndmc`
- **THEN** `platform = "openwrt"`, `iface_source = "custom"`.

#### Scenario: Неизвестная платформа
- **WHEN** маркеров нет (dev-хост)
- **THEN** `platform = "unknown"`, `iface_source = "custom"`, `nwg*` не
  обнаруживаются как прошивочные.

### Requirement: Разделение источников интерфейсов

`firmware_interfaces` в API ДОЛЖЕН содержать только `nwg*`; в `custom` список
пуст. Собственные `awg*` панели не ДОЛЖНЫ попадать в firmware-список.
Профиль НЕ ДОЛЖЕН автоматически перепривязываться к найденному устройству:
выбор `nwg*` — только явное действие пользователя по имени.

На платформе `keenetic` UI ДОЛЖЕН явно показывать источник «прошивка Keenetic
(`nwg*`)» и выбор `nwg*`/«свой движок (`awg*`)» в «Параметры интерфейса» и в
карточке «Состояние маршрутизации» при ошибке маршрутов: выбор `nwg*` сохраняет
`client_iface` и применяет маршруты (apply+commit) без поиска вложенных
настроек. Автоперепривязка профиля по-прежнему запрещена.

Ответ API со списком прошивочных интерфейсов ДОЛЖЕН ВСЕГДА быть массивом;
ошибка сканирования отдаётся отдельным полем `firmware_error`, а не подменой
формы ответа (объект вместо массива запрещён).

Исключение VPN-интерфейсов из выбора физического WAN выполняется по
ПРЕФИКСУ `awg`/`nwg`: любое имя с этим префиксом не может быть физическим
WAN; проверка «префикс + цифры» применяется там, где интерфейсом надо
управлять или привязывать профиль.

Обнаружение `nwg*` как прошивочных интерфейсов выполняется только на
платформе `keenetic`; в режиме `custom` список пуст; на `unknown` `nwg*`
прошивочными не считаются.

#### Scenario: OpenWrt с awg*
- **WHEN** платформа `openwrt`, в системе есть `awg3`
- **THEN** `firmware_interfaces = []`, профили не меняются.

#### Scenario: Явный выбор
- **WHEN** пользователь выбирает живой `nwg9` для профиля
- **THEN** меняется только выбранный профиль; остальные `client_iface` не
  трогаются.

### Requirement: Чтение пира firmware-устройства

Панель ДОЛЖНА читать endpoint/allowed/handshake `nwg*` через
`wg show <iface> dump`, когда UAPI-сокета нет.

#### Scenario: nwg без сокета
- **WHEN** профиль привязан к `nwg*`, сокета нет
- **THEN** учитывается peer с `public_key` профиля, свежим handshake (< 180 c) и
  непустым endpoint; `socket_mark = 0`.

#### Scenario: dump без живого пира
- **WHEN** handshake = 0 или endpoint `0.0.0.0:0`
- **THEN** peer не считается живым для routing/apply; в списке
  `firmware_interfaces` устройство может присутствовать с `handshake = 0`
  (UI показывает его как неактивное), но routing не использует его как живой
  peer; паника и молчаливый успех запрещены.

### Requirement: Ядерный awg* без UAPI

Если у `awg*` нет UAPI-сокета (ядро `kmod-amneziawg`), панель ДОЛЖНА читать
peer из `awg show <iface> dump` (amneziawg-tools), а не падать; `wg` к `awg*`
не применяется. Dump `awg show <iface> dump` применяется ТОЛЬКО когда
`/sys/module/amneziawg` существует (kernel mode); для userspace `awg*` без
UAPI-сокета на Keenetic (`amneziawg-go`) dump не вызывается:
`routing_state.error`/ошибка чтения называет незапущенный интерфейс/отсутствие
UAPI-сокета, а не отсутствие `amneziawg-tools`.

#### Scenario: Модуль есть, сокета нет
- **WHEN** `/sys/module/amneziawg` существует, `awg3` в ядре, сокета нет
- **THEN** dashboard и routing получают endpoint/allowed/handshake из
  `awg show dump`.

#### Scenario: Ни модуля, ни сокета, ни артефакта
- **WHEN** `awg3` отсутствует, сокета нет и артефакта `awgtun-cli` под target
  нет
- **THEN** `routing_state.error` называет отсутствие движка/интерфейса.

#### Scenario: Keenetic legacy userspace awg*
- **WHEN** платформа `keenetic`, userspace `awg*` (`amneziawg-go`), активный
  routing, receipt `rust_static_routing` отсутствует
- **THEN** панель при восстановлении автоматически поднимает движок даже при
  активном routing (разрешение только для platform=keenetic и userspace
  `awg*`), затем применяет/закрепляет маршруты и пишет receipt; без ручного
  «поднимите движок».

### Requirement: Движок AWG на OpenWrt

Панель ДОЛЖНА предпочитать ядерный `kmod-amneziawg`. При его отсутствии или
несовместимости с нужным профилем AWG — запускать `awgtun-cli` (Rust,
AmneziaWG 2.0/3.0/3.1, UAPI совместим с `amneziawg-go`), собранный из
исходников под aarch64/armv7/mipsel (musl). Несовместимость профиля с ядром —
переход на userspace, а не тихий отказ.

Совместимость ядра с профилем ДОЛЖНА определяться пробой возможностей, а не
версией: панель применяет параметры профиля через `awg set <iface> ...`; если
ядро возвращает `EINVAL`/`EOPNOTSUPP`/аналог, панель фиксирует «ядро не
поддерживает требуемый профиль AWG» и уходит в userspace (если артефакт есть)
или даёт явную ошибку со списком неподдержанных параметров.

Версия kmod ДОЛЖНА читаться только как диагностика, в порядке:
`/sys/module/amneziawg/version` → `modinfo -F version amneziawg` → версия
пакета (`opkg status kmod-amneziawg` / `apk info -v`, поле Version) →
`unknown`. Таблицы «строка → поддерживаемые версии AWG» нет; неизвестная
версия совместимость не решает.

Доступность движка для архитектуры ДОЛЖНА доказываться артефактом сборки
(CI собирает все три арки); отсутствие артефакта — явная ошибка «движок
недоступен для <arch>», не тихий переход. Поддерживаются только
`aarch64`/`armv7`/`mipsel` (little-endian); big-endian `mips` — явная ошибка
«движок недоступен для <arch>».

Версия движка ДОЛЖНА читаться из `awgtun-cli --version`; для пина v0.12.0
`awg3_supported = true` в `engine()`.

Панель ДОЛЖНА запускать `awgtun-cli` с `-f`/`--foreground` под своим
супервизором (без него движок демонизируется через `Daemonize::execute()`) и
с `--disable-drop-privileges` — иначе после `drop_privileges()` fwmark для
policy-routing не выставить.

Путь UAPI-сокета ДОЛЖЕН резолвиться одной функцией по движку: userspace
`amneziawg-go` → `/var/run/amneziawg/<iface>.sock`, `awgtun-cli` →
`/var/run/wireguard/<iface>.sock`; эта же функция используется ВСЕМИ чтениями
UAPI-сокета в панели (без дублирования пути).

#### Scenario: kmod есть и принимает профиль
- **WHEN** `/sys/module/amneziawg` существует и `awg set <iface> ...` применяет
  параметры профиля без ошибки
- **THEN** панель конфигурирует ядро и не запускает `awgtun-cli`.

#### Scenario: kmod есть, но параметр отклонён
- **WHEN** `/sys/module/amneziawg` существует, `awg set <iface> ...` возвращает
  `EINVAL`/`EOPNOTSUPP` на параметр профиля
- **THEN** панель переходит на userspace `awgtun-cli` (если артефакт есть) или
  даёт явную ошибку со списком неподдержанных параметров; тихий отказ
  запрещён.

#### Scenario: kmod нет, артефакт есть
- **WHEN** модуля нет, артефакт `awgtun-cli` собран под target
- **THEN** панель запускает `awgtun-cli -f <iface>`
  (`--disable-drop-privileges`) и читает peer из
  `/var/run/wireguard/<iface>.sock`.

#### Scenario: kmod нет, артефакта нет
- **WHEN** модуля нет, артефакта под target нет
- **THEN** явная ошибка «движок недоступен для <arch>: нужен kmod-amneziawg
  или awgtun-cli из сборки под версию OpenWrt»; тихий запуск запрещён.

#### Scenario: Старый движок
- **WHEN** `amneziawg-go` уже держит `/var/run/amneziawg/<iface>.sock`
- **THEN** панель читает его без запуска второго движка.

### Requirement: Инструмент чтения по семейству интерфейса

Инструмент чтения ядерного интерфейса ДОЛЖЕН выбираться по семейству
интерфейса, а не по наличию бинаря:

- `nwg*` (Keenetic, ядро) — `wg show <iface> dump` (wireguard-tools);
- `awg*` (OpenWrt, ядро AmneziaWG) — `awg show <iface> dump`
  (amneziawg-tools); `wg` к `awg*` НЕ применяется.

Если нужного инструмента нет в PATH, панель ДОЛЖНА вернуть явную ошибку
«инструмент <name> не найден»; fallback на другой инструмент и молчаливый
пустой результат запрещены.

#### Scenario: awg без awg-инструмента
- **WHEN** интерфейс `awg3`, в PATH нет `awg`
- **THEN** явная ошибка «инструмент awg не найден»; `wg` не применяется.

#### Scenario: nwg без wg-инструмента
- **WHEN** интерфейс `nwg9`, в PATH нет `wg`
- **THEN** явная ошибка «инструмент wg не найден»; `awg` не применяется.

### Requirement: Пакеты amneziawg панель не устанавливает

В официальном фиде OpenWrt пакетов amneziawg нет (`awg`/amneziawg-tools и
`kmod-amneziawg` — из сторонних сборок под конкретную версию OpenWrt и
target/subtarget). Панель НЕ ДОЛЖНА устанавливать эти пакеты сама. При
отсутствии `awg` или модуля `amneziawg` панель ДОЛЖНА вернуть явную ошибку с
указанием, что нужны `amneziawg-tools`/`kmod-amneziawg` из сборки под
конкретную версию OpenWrt.

Набор поддерживаемых версий AWG ДОЛЖЕН зависеть от версии OpenWrt: AWG 3.1
поддерживается не везде (например, релизы сборок: 24.10.8+/25.12.5+ для
AWG 3.1; 24.10.0 — AWG 2.0).

#### Scenario: нет awg на OpenWrt
- **WHEN** платформа `openwrt`, интерфейс `awg*`, в PATH нет `awg`
- **THEN** явная ошибка «нужен amneziawg-tools из сборки под версию OpenWrt»;
  панель не пытается установить пакет.

#### Scenario: нет модуля amneziawg
- **WHEN** платформа `openwrt`, `/sys/module/amneziawg` отсутствует, артефакта
  `awgtun-cli` нет
- **THEN** явная ошибка «движок недоступен для <arch>: нужен kmod-amneziawg
  или awgtun-cli из сборки под версию OpenWrt» (тот же текст, что в сценарии
  «kmod нет, артефакта нет»); тихий отказ запрещён.

### Requirement: nwg не физический WAN

Предикат «VPN-интерфейс» ДОЛЖЕН исключать и `awg*`, и `nwg*` в детекте
физического WAN и в классификации интерфейсов.

#### Scenario: Дефолт через nwg
- **WHEN** на Keenetic default-маршрут идёт через `nwg9`
- **THEN** `physical_wan` не выбирает `nwg9`; правило endpoint-через-WAN не
  создаёт петлю.

### Requirement: Объяснимый отказ apply

Если `iface_source = custom`, `awg*` нет, а живые `nwg*` есть, сообщение
ДОЛЖНО называть несовпадение источника.

#### Scenario: Несовпадение источника
- **WHEN** apply не может найти `awg3`, а dump показывает живой `nwg9`
- **THEN** `routing_state.error` называет несовпадение `custom`/`awg*` против
  `firmware`/`nwg*`; строка `No such file or directory` наружу не уходит.
  На Keenetic текст ДОЛЖЕН говорить, что профиль привязан к пользовательскому
  `awgN`, но на Keenetic используются интерфейсы прошивки `nwg*`, и предлагать
  выбрать `nwg*` в «Параметры интерфейса» (без фразы «поднимите движок»/
  «custom»).
