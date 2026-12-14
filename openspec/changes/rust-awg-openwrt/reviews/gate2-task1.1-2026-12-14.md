# Gate #2 review — task 1.1 (`rust-awg-openwrt`)

Date: 2026-12-14

## Verdict: PASS (с замечаниями, не блокирующими)

## Логика vs spec

- `platform_info` (`rust/panel/src/awg_profiles.rs:34-51`) совпадает со спекой:
  - `bin/ndmc` + `opt/bin/sh` → `("keenetic","firmware")` (`awg_profiles.rs:42-45`);
  - `etc/openwrt_release` || `etc/rc.common` → `("openwrt","custom")` (`:46-49`);
  - иначе `("unknown","custom")` (`:50`).
- Приоритет корректен: keenetic проверяется первым, поэтому Keenetic-корень с
  OpenWrt-маркером остаётся `keenetic`. `specs/awg/spec.md:9-15` соблюдено.
- JSON-ключи ровно `platform`/`iface_source` (`awg_profiles.rs:27-29`), значения
  ровно из множеств `{keenetic,openwrt,unknown}` / `{firmware,custom}`.

## Тест

- `platform_info_maps_keenetic_openwrt_and_unknown`
  (`rust/panel/src/awg_profiles/tests.rs:12-27`) реально создаёт три временных
  корня и файлы-маркеры через `std::fs::write`, функцию не мокает. Проверяет все
  три состояния и оба поля `iface_source`.

## Прогон

- `cargo test -p nfqws2-strategy awg_profiles`:
  `test result: ok. 10 passed; 0 failed; 1 ignored; 411 filtered out`
- `cargo clippy -p nfqws2-strategy --all-targets -- -D warnings`:
  `Finished dev profile [unoptimized + debuginfo]` — предупреждений нет.

## Побочные эффекты

- `firmware_interfaces` (`awg_profiles.rs:55-76`) не сломан: по-прежнему идёт
  через `nfqws2_awg_profile::live_interfaces`, которая фильтрует только `nwg*`
  (`rust/awg-profile/src/firmware.rs:28-33, 89`); `awg*` не попадает.
- Дублирования с preflight нет: `rust/panel/src/preflight.rs` — это
  `/api/system/preflight` (системные проверки), к детекту платформы отношения
  не имеет.

## Замечания (не блокируют)

1. Тест не покрывает сценарий приоритета из spec (Keenetic-корень, где есть ещё
   и `etc/openwrt_release`). Логика верна (`awg_profiles.rs:42-45` раньше
   `:46`), но регрессию никто не ловит. Стоит добавить четвёртый корень с обоими
   маркерами и assert `("keenetic","firmware")`.
2. Проверка маркеров продублирована в трёх местах:
   `router-command/src/lib.rs:75` (keenetic shell), `config/src/paths.rs:80`
   (openwrt), `panel/src/awg_rules/kernel/redirect.rs:4` (keenetic). Общего
   хелпера на тройку (platform, iface_source) нет. Приемлемо для 1.1; кандидат
   на чистку в задаче 4.1.

## Итог

PASS · archive-ready: yes (замечания — декоративные, не нарушают acceptance 1.1)
