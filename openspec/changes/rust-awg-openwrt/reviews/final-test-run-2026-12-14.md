# Финальный прогон задачи 4.2 — 2026-12-14, HEAD bb606fd

## Результаты

| Команда | Результат |
|---|---|
| `cargo test -p nfqws2-awg-profile --no-fail-fast` | 262 passed, 0 failed, 4 ignored |
| `cargo test -p nfqws2-config -p nfqws2-trace` | 3 / 8 / 12 passed, 0 failed |
| `cargo test -p nfqws2-awg-rules --no-fail-fast` | 325 passed, 0 failed, 105 ignored |
| `cargo test -p nfqws2-strategy awg --no-fail-fast` | 54 passed, 0 failed, 2 ignored (370 filtered out) |
| `cargo clippy -p nfqws2-awg-profile -p nfqws2-awg-rules -p nfqws2-strategy -p nfqws2-trace -p nfqws2-config --all-targets -- -D warnings` | чисто |
| `frontend/`: `npm run build` | ok |
| `frontend/`: `npm test` | 348 passed, 0 failed |

## Закрытые minor gate2-final

1. Снят `cfg` с `dump_peer_parts` в `runtime.rs:553`.
2. `ServerPane.tsx:260-262` показывает `firmware_error` при пустом списке.
3. DRY: `valid_managed_iface` и `require_active_iface`.
4. Doc `firmware.rs:114-115`, тест `runtime.rs:986-995` с реальным UnixListener.
5. Порядок в `linux.rs:1213-1228` приведён к userspace.
6. 4.1 отмечена частично в tasks.md (единый `wg show` отложен).

## Браузерная проверка UI (2026-12-14, после разрешения владельца)

Headless `/usr/bin/chromium` через `puppeteer-core` (уже в `frontend/`), собранный frontend + мок API по контрактам `types/api.ts`, viewport 1280x900 и 375x812:
- `firmware_interfaces: ["nwg0","nwg1"]` — селектор «Интерфейс прошивки» видим, переключение на `nwg1` меняет значение; 0 ошибок консоли, overflow нет.
- `firmware_interfaces: []` + `firmware_error` — селектор скрыт, видим `role="alert"` с точным текстом ошибки; 0 ошибок, overflow нет.
- `firmware_interfaces: []`, `firmware_error: null` — ни селектора, ни alert.
- Обход 20 вкладок SPA на обоих viewport — 0 console/pageerror, 0 overflow.
- Скриншоты: `/tmp/ui-check-{a,b,c}-{1280,375}.png`, `/tmp/ui-check-d-awg2-{1280,375}.png`.
- Не проверено: реальный backend/роутер и сохранение `POST /api/awg2/config` кликом; UI работал против моков по контрактам типов.

## Не проверено

- Сборка под non-linux target.
- Прогоны panel целиком: пре-существующие 15 падений `dnsserver::tests::*` вне change.

## Rework 5: живой Keenetic (2026-12-15)

Изменено после жалобы владельца на текст «поднимите движок» и отсутствие выбора `nwg*` в UI:
- `runtime.rs`: `dump_peer_parts` только для `nwg*`/kernel; пользовательский `awg*` без сокета — «интерфейс ... не запущен (нет UAPI-сокета)», без вызова `awg`.
- `client.rs`: legacy Keenetic routed без `rust_static_routing` разрешён и для `nwg*`; `up_profile` не стартует движок для `nwg*` (профиль использует интерфейс прошивки).
- `awg_profiles.rs`: `boot_apply` вызывается и при частичной ошибке restore; warn лог сохраняется.
- `view.rs`: адаптивный текст ошибки Keenetic («интерфейсы прошивки nwg*», «Параметры интерфейса»), без «поднимите движок» вне Keenetic.
- UI `AWG2.tsx`: в карточке ошибки выбор `nwg*` (дефолт — парный `awgN→nwgN` или текущий `nwg*`) и кнопка «Привязать к прошивке и применить» (`POST /api/awg2/config` → `routing/apply` → `routing/commit`); подсказка меняется, если профиль уже на `nwg*`. `ServerPane.tsx`: видимый выбор «Интерфейс» с пустым `awg*` и списком `nwg*`.
- Тесты: `cargo test -p nfqws2-awg-profile` 265 passed / 4 ignored; clippy `-D warnings` чисто.
- Пересобран фид `dist/rust-feeds/mipsel-3.4_kn/2.0.0-ea-1+rust35` и установлен на живой Keenetic (md5 бинаря совпал).
- Живой прогон: `GET /api/awg2` → `platform=keenetic`, `iface_source=firmware`, 6 интерфейсов `nwg*`, профиль привязан к `nwg3`; после рестарта панели restore без ошибок, `amneziawg-go -f awg1` поднялся сам (`awg1.sock`). `routing/apply` упирается в существующий профиль `awg1` без свежего handshake — состояние конфига владельца, не регрессия change.
- Headless Chromium (живой Keenetic через SSH-туннель 18091), 1280×900 и 375×812: видны селектор «Интерфейс прошивки (nwg*)» (`nwg3` выбран, подсказка «уже привязан»), выбор «Интерфейс» в «Параметры интерфейса», 0 console/pageerror, overflow нет; скриншоты `/tmp/live-awg2-{1280,375}.png`.
- Не проверено: OpenWrt-стенд (изменения платформенные; юнит-тесты `platform=openwrt`/`custom` зелёные), полный `cargo test` всего workspace (пре-существующие падения вне change).


## Unified bindings + preflight (2026-12-15, rust36)

- `firmware::apply_bindings` / `matching_interface`: profile is bound to live Keenetic `nwg*` by server public key; off Keenetic stored `nwg*` reverts to `awg{i}`. Wired into `profile_status` and `restore`.
- Live Keenetic after deploy `2.0.0-ea-1+rust36`: `awg2 -> nwg2`, `awg4 -> nwg4` rewritten in `awg.json`; no `amneziawg-go` duplicates spawned.
- Preflight (`/api/system/preflight`) adds DNS-server and `nfqws2` checks; engine check reports selected backend: kernel `kmod-amneziawg` preferred, then `amneziawg-go`. There is no Rust AWG engine in this build; the Rust-first request cannot be satisfied without implementing one.
- Caveat: creating a connection still does not create a firmware `WireguardN` via `ndmc`; firmware-only tunnels without a matching profile are not shown as synthetic list rows.
