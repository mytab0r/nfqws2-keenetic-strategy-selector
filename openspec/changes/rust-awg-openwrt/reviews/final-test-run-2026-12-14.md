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