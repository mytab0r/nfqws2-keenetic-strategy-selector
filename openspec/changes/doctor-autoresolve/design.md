# Design: doctor-autoresolve

## Маршрутизация

- `plan.rs::resolve_with_mtu_edit_mode`: удалить безусловную запись `skipped`
  для enabled tunnel-зон, у которых нет ни одного flow (динамическая зона без
  learned/static destinations). Реальные мёртвые зоны по-прежнему попадают в
  `skipped` из per-flow проверки.
- Пустая сохранённая политика/журнал: не держать вечный warning и не считать
  состояние неготовым из-за `learned.is_some()` без адресов; при Apply/Commit
  с пустым `skipped` очищать warning и `rust_static_routing.warning`.
- Авто-применение: `boot_apply` и фоновый resync применяют сохранённую
  ревизию, когда `routing_wanted`, но нет receipt/ready/active или ревизии
  расходятся; `install_in_worker` доводит Apply→Commit без пользователя. Ошибки
  дедуплицируются/бэкоффятся, пустой план не даёт ошибку commit.

## Doctor

- Все записи реестра `auto: true`; сырые ручные отчёты заменяются безопасными
  действиями с `Host::backup_file`, `journal.jsonl`, `quarantine`.
- `native_available` + `module_outdated`: один смысл (чужой vermagic), устаревший
  модуль/версия уводятся в карантин, дубль находки сворачивается.
- `orphan_route`: один `ip -4/-6 route show table all` на семью, разбор таблиц;
  лечение удаляет только свои правила/таблицы после journal.
- `orphan_socket`: проверка owner-sidecar и grace-периода, не трогать живой
  сокет/интерфейс во время перезапуска.
- `foreign_go`, `panel.duplicate`: останавливать только чужой/лишний процесс,
  никогда текущий pid панели; journal до действия.
- `data.json.valid`: бэкап повреждённого файла, восстановление последнего
  валидного бэкапа либо пустого валидного документа с сохранением копии.
- Панель: startup лечит все auto-проверки; 60с-таймер detect+auto-heal;
  GET-эндпоинты остаются read-only; POST /apply сохраняется для совместимости.

## UI

- `routingStateMessage` и `AWG2.tsx`: нет `showApply`/ручных POST apply+commit;
  статус говорит об автоматическом применении/ошибке.
- `DoctorStatus.tsx`: авто-опрос, нет кнопок «Исправить»/подтверждения, есть
  состояния загрузки/пусто/ошибка и `aria-live`.

## Rust-only чистка

- Удалить `rust/mihomo`, `rust/panel/src/mihomo.rs`, маршруты `/api/mihomo/*`,
  зависимость `nfqws2-mihomo`.
- Из `rust-release.yml` убрать сборку Go-движка и его ассеты; удалить
  `release.yml` (legacy Go); восстановить передачу `--awgtun "$N2S_AWGTUN_BIN"`
  в `scripts/build-rust-compact.sh`; удалить `build-engine.*` и Go-инструкции из
  README. `cmd/**`, `internal/**`, `*.go` остаются read-only legacy.
