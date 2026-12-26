- **STATUS:** RESOLVED
- **Дата:** 2026-12-27
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-mihomo-rust-4-1-1.md

## Что не сошлось

Факт: `claude` превысил таймаут 2400 с. Ветка `task/openspec-next-mihomo-rust-4-1-1` запушена, PR не открыт, нет доказательства red→green.

## Решение

Доделано вручную на ветке `task/openspec-next-mihomo-rust-4-1-1` (HEAD `f666f73` + фикс секретного URL в UI):

1. Исправлен дефект: `list_subscriptions` (`/api/mihomo/subscriptions` GET) теперь отдаёт `SubscriptionView` с `masked_url()` (scheme + host), секретный URL не попадает в UI (была утечка — отдавался неотmaskированный `Subscription`).
2. Добавлен тест `mihomo_subscriptions_ui_hides_secret_url` в `rust/panel/src/mihomo.rs` (маскирование секрета в UI).
3. Тесты маскирования секретов (`secrets.rs`) и расписания обновления (`subscription::tests::due_*`, `fetch_all` с маской ошибки) — реально проходят (`cargo test --locked -p nfqws2-mihomo`, 45 тестов).
4. Права 0600/0700 на `<data>/mihomo/subscriptions/`, `<id>.response`, `subscriptions.json` — проверены тестами.
5. Сетевой запрос мокируется в тестах (`fetch` инжектируется), реальных запросов нет.
6. `cargo clippy --all-targets -- -D warnings` и полный прогон `cargo test --locked -p nfqws2-mihomo -p nfqws2-strategy` зелёные (45 + 469 тестов).
7. `scripts/agent/check.sh --fast` зелёный (гигиена C1..C21, C12 CHANGELOG, C14 нет AI-атрибуции).
8. `scripts/agent/red_green.sh --task openspec-next-mihomo-rust-4-1-1` — RED→GREEN подтверждён (red `rc=1`, green `rc=0`, `weak: null`).
9. `python3 scripts/agent/review.py --slug openspec-next-mihomo-rust-4-1-1 --base origin/n2s --skip-contract-check` — REVIEW APPROVE.

Команды проверки:
- `cargo test --locked -p nfqws2-mihomo -p nfqws2-strategy`
- `cargo clippy --locked -p nfqws2-mihomo -p nfqws2-strategy --all-targets -- -D warnings`
- `bash scripts/agent/check.sh --fast`
- `bash scripts/agent/red_green.sh --task openspec-next-mihomo-rust-4-1-1 --cmd 'cargo test --locked -p nfqws2-strategy mihomo_subscriptions_ui_hides_secret_url 2>&1 | tee /dev/stderr | grep -q "1 passed"'`

## Как закрыто

`STATUS: RESOLVED` + запись выше (что доделано и какими командами проверено). Чебокс 4.1.1 в `openspec/changes/mihomo-rust/tasks.md` помечен [x]. Применено правило lessons L-030 (TEST_CMD + evidence перед полировкой).
