# Tasks: doctor-autoresolve

- [x] 1.1 Убрать ложный `skipped`/warning пустых динамических зон в
      `rust/awg-rules/src/kernel/plan.rs`; регрессионный тест red→green.
- [x] 1.2 Очистка устаревшего warning/`rust_static_routing.warning` и корректное
      состояние пустой learned-политики (`kernel.rs`), тесты.
- [x] 1.3 Авто-применение сохранённой маршрутизации: `boot_apply_needed`,
      worker resync для `applied==0/!ready/saved>applied`, пустой Commit,
      дедупликация ошибок; тесты.
- [x] 2.1 Все проверки doctor `auto: true`, безопасные лечения с
      backup/journal; дубль `native_available`/`module_outdated`; тесты.
- [x] 2.2 `orphan_route` через `route show table all`; `orphan_socket` grace/owner;
      foreign_go/panel.duplicate без убийства текущего pid; `data.json.valid`
      восстановление; `foreign_owner`/`panel_collision`/`go_hooks`/dangling; тесты.
- [x] 2.3 Панель: startup лечит все auto-проверки, таймер detect+auto-heal; GET
      read-only; тесты panel doctor.
- [x] 3.1 UI: убрать ручные apply/исправить, авто-опрос DoctorStatus; тесты.
- [x] 3.2 Убрать Mihomo-крейт/модуль/маршруты; Go-движок из release workflow,
      удалить legacy Go release workflow, `build-engine.*`, Go-инструкции README;
      восстановить `--awgtun` в сборке фида; тесты.
- [x] 4.1 CHANGELOG/ADR/evidence; полный `scripts/agent/check.sh`; PR в `n2s`.
