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
- [x] 1.7.1 Тимер 60 с, только чтение, в `panel/src/doctor.rs`; `detect(all)` не мутирует ФС.
      Проверка: тест на отсутствие побочных эффектов (mtime/список файлов до/после).
- [ ] 1.7.2 Запуск/остановка цикла со стартом панели (`panel/src/doctor.rs`, `panel/src/lib.rs`); тест жизненного цикла (вкл/выкл).
- [x] 1.8 UI: карточка «Состояние» показывает находки doctor и кнопку
      «Исправить» для `auto`-проверок (`frontend`), `npm test -- --run`.
- [ ] 1.9.1 Панель нормализует `awg.json` после порченого состояния,
      туннели поднимаются без ручных действий; только по отдельной команде владельца.
      Тест: сравнение `awg.json` до/после на живом KN-1010.

## Фаза 2 — перехват и удаление Go

- [x] 2.1 `awg.engine.foreign_go`: детект процесса `amneziawg-go` вне
      супервизора панели (по pid/owner-маркерам), `adopt` =
      stop → `ip link del` → `rm socket` → старт своего движка.
      Тест на подставном раннере.
- [x] 2.2 `engine_order` в настройках + capability-проба для `firmware`/ядра
      (применить параметры, прочитать назад; `EINVAL`/`EOPNOTSUPP` → следующий).
      Тест: проба «не поддерживает» → выбран следующий движок.
- [x] 2.3.1 `engine_order` по умолчанию не `amneziawg-go` (awgtun или пусто);
      Go не стартует без явного `engine_order`. Тест: `cargo test -p nfqws2-awg-profile`.
- [x] 2.3.2 awgtun-cli в фиде под mipsel/arm: фиксированный commit `738ce7e`, SHA256, ELF-check;
      файлы: `scripts/build-compact-feed.py`, `.github/workflows/rust-release.yml`, `packaging/compact/deps.sh`;
      проверка: `python3 scripts/test-compact-feed.py` (команда из CI compact.yml) + проверка SHA256/ELF в скрипте сборки (`rust_release_elf.check_elf`).
- [ ] 2.4.1 Удалить `amneziawg-go` из `packaging/install.sh` (сокеты и Go-хуки);
      проверка: `sh -n packaging/install.sh`.
- [ ] 2.4.2 Бэкап в `/opt/root/pre-rust-*` при удалении, пользовательские данные не трогать;
      прогон установки в chroot/каталог-стенд.
- [ ] 2.5.1 Удалить ветки запуска `amneziawg-go` из
      `awg-profile/src/client/linux/launcher.rs` и сообщения про go из `client/linux.rs`.
- [ ] 2.5.2 Оставить read-only детектор foreign-движка; тест на подставном раннере.
- [ ] 2.6.1 `docs/rust-native.md`: Go-движок больше не поддерживается, порядок и миграция.
- [ ] 2.6.2 `CHANGELOG.md`: запись об отказе от Go-движка.

## Фаза 3 — merge с прошивкой

- [ ] 3.1.1 Поле `firmware_link` в модели профиля (аддитивное); тесты на `firmware.rs`.
- [ ] 3.1.2 Идентичность по `public_key`, фолбэк endpoint; тест.
- [ ] 3.2.1 Парсер блока `interface WireguardN` из `ndmc show running-config` (включая `wireguard asc`).
- [ ] 3.2.2 `iface_source = firmware`, `client_iface = nwgN`; тест на фикстуре `router_root` (ключи/обфускация совпадают).
- [ ] 3.3.1 Пул адресов `/24`: занятые из `ip -o addr show`, `show running-config`, профилей.
- [ ] 3.3.2 Переаллокация дубликата; тест.
- [ ] 3.4.1 Экспорт профиля → `WireguardN`: выбор свободного слота.
- [ ] 3.4.2 Транзакция `ndmc`, дифф `show running-config`, rollback при ошибке; тест на подставном раннере.
- [ ] 3.5.1 `GET /api/awg2/firmware/merge` (отчёт linked/conflicts/importable/exportable), `confirm`.
- [ ] 3.5.2 `POST /api/awg2/firmware/import` + `POST /api/awg2/firmware/export`, `confirm`; матрица конфликтов §2.4 design.md.
- [ ] 3.6 (владельца) Проверка на живом Keenetic: импорт `nwg6`/`nwg9` в панель, экспорт тестового профиля, дифф `show running-config`.

## Фаза 4 — нативный приоритет и финал

- [ ] 4.1.1 `iface_source`/выбор интерфейса по результату capability-пробы (прошивка → `nwg*`, иначе `awgtun`/`awg*`).
- [ ] 4.1.2 Тест: профиль AWG 3.1 на прошивке без поддержки → Rust-движок.
- [ ] 4.2 Убрать из кода последние упоминания Go как движка (`grep -rn 'amneziawg-go' rust/` — только детектор и docs).
- [ ] 4.3.1 Итоговый прогон: `cargo test` (workspace), `clippy -D warnings`, `npm --prefix frontend test -- --run`.
- [ ] 4.3.2 qemu-стенд OpenWrt.
- [ ] 4.4.1 Обновить `openspec/changes/rust-awg-openwrt/` (ссылки на этот change).
- [ ] 4.4.2 Обновить `docs/rust-native.md`, `CHANGELOG.md`.

## Зависимости

- Фаза 1 п.1.1 независима и делается сразу.
- Фаза 2 требует `awgtun-cli` в фиде (см. `rust-awg-openwrt` 2.x) — иначе Go
  остаётся движком по умолчанию для платформ без Rust-движка.
- Фаза 3 требует прохождения gate по `rust-awg-openwrt` (платформа/`iface_source`).
