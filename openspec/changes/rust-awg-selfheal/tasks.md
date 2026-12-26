# Tasks: doctor, merge, engine selection

Правило для каждой задачи: код + unit-тест на подставном раннере + `cargo check
-p nfqws2-strategy --tests --locked` + `cargo clippy -D warnings`. Живой
Keenetic — только по отдельной команде владельца.

## Фаза 0 — наблюдаемость (ничего не меняет)

- [x] 0.1 Каркас `rust/awg-profile/src/doctor/`: `Check`, `Severity`, `Finding`,
      `Outcome`, `Host` (фасад над `nfqws2_store`, `router_command::Runner`,
      `awg_rules::kernel`), реестр `checks()`.
      Тест: реестр не пуст, id уникальны, `detect` не мутирует ФС (проверка по
      mtime/списку файлов).
- [x] 0.2 Реализовать `detect` для всех строк матрицы §1.1 design.md (лечения —
      заглушки `Outcome::Manual`). Никаких записей на диск.
      Сейчас детектятся: `awg.receipt.stray_active`, `awg.receipt.dangling_target`,
      `awg.engine.orphan_socket`, `awg.engine.native_available`,
      `awg.engine.module_outdated`.
- [x] 0.3 `panel/src/doctor.rs` + маршруты `GET /api/system/doctor`
      (отчёт) и `GET /api/system/doctor/{id}`; только чтение.
      Тест роутера: 200 и JSON-схема.
- [x] 0.4 Включить коды doctor в `GET /api/diagnostics/report`
      (allowlist полей, без секретов). Тест: в отчёте нет `private_key`,
      `preshared`, `password`, `endpoint` целиком.
- [ ] 0.5 Прогон детекта на живом KN-1010 (read-only, по команде владельца):
      зафиксировать фактический вывод по каждому id в
      `openspec/changes/rust-awg-selfheal/reviews/doctor-baseline.md`.
- [x] 0.6 `awg.engine.module_outdated`: детект `amneziawg.ko` с чужим
      vermagic (KN-1010: ndm-5 против ndm-6), ручное лечение-отчёт;
      пересборка скриптом `packaging/build-amneziawg-module.sh` (ADR
      `adr-native-awg.md`). Тест: `doctor.rs`, `test-amneziawg-module-build.sh`.

## Фаза 1 — лечение данных

- [x] 1.1 `awg.receipt.stray_active` (тот самый инцидент): детект + лечение
      через `awg_rules::policy::write`; `auto = true`.
      Тест на реальной форме документа из awg.json (stray-профиль вне targets,
      `rust_managed: true`) — по образцу уже добавленного теста
      `stale_legacy_active_flag_does_not_block_rust_owned_routing_documents`.
      Проверка: `cargo test -p nfqws2-awg-profile --lib doctor`.
- [x] 1.2 Инфраструктура лечения: лок данных, бэкап в
      `<data>/var/doctor/<ts>/`, `journal.jsonl`, `heal(apply: bool)`,
      идемпотентность (второй прогон — `no-op`).
      Тест: повторный `heal` не меняет файлы; бэкап побайтно равен исходнику.
- [x] 1.3 `POST /api/system/doctor/apply` `{checks|all, confirm}`; отказ без
      `confirm`; отказ при чужом локе (второй экземпляр панели).
      Реализовано: 400 без `confirm`/на неизвестный id, 409 при занятом `.store/lock`
      (`Store::try_transaction`), 200 возвращает `HealReport` (`heal_checks`).
- [x] 1.4 `auto`-лечения: `rules.helper.stale`, `accel.landmark.foreign_boot`,
      `awg.engine.orphan_socket`, `fs.temp_residue`.
      Тесты: чужой `boot_id` → карантин; helper не совпадает → перезапись;
      сокет без owner-маркера → удаление вместе с `awgN`.
      - [x] `awg.engine.orphan_socket` (detect + heal, подставной раннер)
      - [x] `rules.helper.stale`
      - [x] `accel.landmark.foreign_boot`
      - [x] `fs.temp_residue`
- [x] 1.5 Ручные лечения с отчётом: `awg.address.foreign_owner` (кейс
      `nwg4`/10.77.16.137), `awg.rules.orphan_route`, `nfqws.go_hooks`,
      `panel.duplicate`, `awg.receipt.dangling_target`, `awg.active_id.dangling`.
      Тест на каждый: `detect` находит, `heal` без `confirm` — `Manual`.
      - [x] `awg.receipt.dangling_target` (detect + heal с бэкапом/журналом)
      - [x] `awg.address.foreign_owner`, `awg.rules.orphan_route`, `nfqws.go_hooks`,
            `panel.duplicate`, `awg.active_id.dangling` (detect + heal с отчётом;
            без `confirm` — `manual`, с `confirm` — quarentine/удаление или отчёт)
- [x] 1.6 Вызов на старте панели: `detect(all)` в журнал, затем
      `heal(auto && Blocking)` до
      `restore_clients_with_routing_endpoint_launch`
      (`panel/src/awg_profiles.rs:738`). Тест: панель стартует на «грязном»
      документе и поднимает туннели.
- [ ] 1.7 Периодический детект (60 с, только чтение) — данные для дашборда;
      тест на отсутствие побочных эффектов.
- [x] 1.8 UI: карточка «Состояние» показывает находки doctor и кнопку
      «Исправить» для `auto`-проверок (`frontend`), `npm test -- --run`.
- [ ] 1.9 Проверка на живом Keenetic (по команде владельца): панель сама
      нормализует `awg.json` после искусственно испорченного состояния,
      туннели поднимаются без ручных действий.

## Фаза 2 — перехват и удаление Go

- [x] 2.1 `awg.engine.foreign_go`: детект процесса `amneziawg-go` вне
      супервизора панели (по pid/owner-маркерам), `adopt` =
      stop → `ip link del` → `rm socket` → старт своего движка.
      Тест на подставном раннере.
- [ ] 2.2 `engine_order` в настройках + capability-проба для `firmware`/ядра
      (применить параметры, прочитать назад; `EINVAL`/`EOPNOTSUPP` → следующий).
      Тест: проба «не поддерживает» → выбран следующий движок.
- [ ] 2.3 `awgtun-cli` движком по умолчанию в фиде (mipsel Entware + арх
      OpenWrt), `amneziawg-go` не стартует без явного `engine_order`.
      Проверка: `cargo test -p nfqws2-awg-profile`, e2e qemu-стенд OpenWrt.
- [ ] 2.4 `packaging/install.sh`: удалить `amneziawg-go`, его сокеты и Go-хуки,
      бэкап в `/opt/root/pre-rust-*`, пользовательские данные не трогать.
      Тест: `sh -n packaging/install.sh` + прогон установки в chroot/каталог-стенд.
- [ ] 2.5 Удалить ветки запуска `amneziawg-go` из
      `awg-profile/src/client/linux/launcher.rs` (и `client/linux.rs`
      сообщения про go); оставить read-only детектор foreign-движка.
- [ ] 2.6 Документы: `docs/rust-native.md`, `CHANGELOG.md` — Go-движок больше
      не поддерживается; порядок движков и миграция.

## Фаза 3 — merge с прошивкой

- [ ] 3.1 `firmware_link` в модели профиля (аддитивное поле), идентичность по
      `public_key`, фолбэк endpoint; тесты на коде `firmware.rs`.
- [ ] 3.2 Импорт `nwgN` → профиль: парсер блока `interface WireguardN` из
      `ndmc show running-config` (включая `wireguard asc` параметры),
      `iface_source = firmware`, `client_iface = nwgN`.
      Тест: реальные конфиги из `router_root` фикстуры → профиль совпадает по
      ключам/обфускации.
- [ ] 3.3 Пул адресов: подсеть профиля `/24`, занятые из `ip -o addr show`,
      `show running-config`, профилей; переаллокация дубликата.
- [ ] 3.4 Экспорт профиля → `WireguardN`: выбор свободного слота, транзакция
      `ndmc`, дифф `show running-config`, rollback при ошибке.
      Тест: подставной раннер (слот занят → следующий; отказ на середине →
      удаление созданного).
- [ ] 3.5 API и UI: `GET /api/awg2/firmware/merge` (отчёт: linked/conflicts/
      importable/exportable), `POST /api/awg2/firmware/import`,
      `POST /api/awg2/firmware/export` — все с `confirm`. Матрица конфликтов
      §2.4 design.md.
- [ ] 3.6 Проверка на живом Keenetic (по команде владельца): импорт `nwg6`/`nwg9`
      в панель, экспорт одного тестового профиля, дифф `show running-config`.

## Фаза 4 — нативный приоритет и финал

- [ ] 4.1 `iface_source`/выбор интерфейса по результату capability-пробы
      (прошивка понимает профиль → `nwg*`; иначе `awgtun`/`awg*`).
      Тест: профиль AWG 3.1 на прошивке без поддержки → Rust-движок.
- [ ] 4.2 Убрать из кода последние упоминания Go как движка
      (`grep -rn 'amneziawg-go' rust/` — только детектор и docs).
- [ ] 4.3 Итоговый прогон: `cargo test` (workspace), `clippy -D warnings`,
      `npm --prefix frontend test -- --run`, qemu-стенд OpenWrt.
- [ ] 4.4 Обновить `openspec/changes/rust-awg-openwrt/` (ссылки на этот change),
      `docs/rust-native.md`, `CHANGELOG.md`.

## Зависимости

- Фаза 1 п.1.1 независима и делается сразу.
- Фаза 2 требует `awgtun-cli` в фиде (см. `rust-awg-openwrt` 2.x) — иначе Go
  остаётся движком по умолчанию для платформ без Rust-движка.
- Фаза 3 требует прохождения gate по `rust-awg-openwrt` (платформа/`iface_source`).
