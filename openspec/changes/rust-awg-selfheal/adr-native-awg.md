# ADR: нативный AmneziaWG и пересборка amneziawg.ko под актуальный ndm

## Контекст

KN-1010 после обновления прошивки: `uname -r` = `4.9-ndm-6`,
`/proc/modules` содержит `wireguard` и `xt_WGOBFS`, а
`/opt/etc/awg-manager/modules/amneziawg.ko` собран с vermagic
`4.9-ndm-5 SMP mod_unload MIPS32_R2 32BIT` (рядом `amneziawg.version` =
`4.9-ndm-5`). Ядро не может загрузить модуль чужого vermagic, поэтому нативный
путь AWG недоступен, хотя всё остальное для него есть.

## Решение

1. Приоритетный путь — kernel `amneziawg` + `xt_WGOBFS`.
2. `amneziawg.ko` всегда пересобирается под актуальный release ядра
   (`4.9-ndm-N`) из исходников модуля и заголовков ndm. Версия не хардкодится:
   `packaging/build-amneziawg-module.sh` берёт `RELEASE` из `N2S_UNAME_R` или
   `uname -r`, требует совпадения `KERNEL_DIR` с этим release, собирает
   `amneziawg.ko`, проверяет vermagic и кладёт `amneziawg.version` = `RELEASE`.
   При несовпадении заголовков или vermagic скрипт падает с обеими версиями.
3. До совпадения vermagic клиент работает через userspace `amneziawg-go` как
   fallback (существующее поведение runtime).
4. Доктор показывает причину: `awg.engine.native_available` (нативный путь
   недоступен) и `awg.engine.module_outdated` (модуль собран под другое ядро,
   severity Warn, `auto = false`; лечение ручное — пересборка).
5. `docs/goal.md` не меняется.

## Последствия

- После каждого обновления KeeneticOS (смена `ndm-N`) нужна пересборка
  модуля под новые заголовки; до неё деградации нет — работает fallback.
- Тесты: `packaging/test-amneziawg-module-build.sh` (offline-стенд),
  `doctor.rs` (`module_outdated`) и `runtime.rs`
  (`native_awg_rejects_module_with_foreign_vermagic`).
