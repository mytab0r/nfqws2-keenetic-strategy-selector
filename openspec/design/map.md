# Карта репозитория (живой дизайн)

Путь → крейт/модуль → ответственность → где тесты. Пути существуют в
репозитории; при переносе/переименовании обновляй эту карту в том же PR.

## 1. Корень и процесс

| Путь | Что это | Проверка |
|---|---|---|
| `PROJECT.md` | паспорт проекта, входная точка | аудит ссылок/ревью |
| `AGENTS.md`, `CLAUDE.md` | правила для агентов (CLAUDE.md → AGENTS.md) | `scripts/agent/audit.py`, `hygiene.py` |
| `docs/goal.md`, `docs/contracts.md` | цель и реестр инвариантов C1–C20, D1–D4 | C-проверки в `scripts/agent/hygiene.py` |
| `docs/` | runbook-и, политики, контракты миграции | `scripts/agent/audit.py` (docs.dead_path) |
| `openspec/project.md`, `openspec/changes/` | контекст и change-планы (proposal/design/tasks/рецензии) | `hygiene.py` C13, C20; `audit.py` (openspec.*) |
| `openspec/design/` | постоянный дизайн: архитектура, данные, тесты, эта карта | ревью, аудит ссылок |
| `agents/` | конвейер: `roles/`, `tasks/`, `memory/` (уроки, ADR), `escalations/`, `evidence/`, `pipeline.yml`, `PROMPT.md` | `scripts/agent/tests/test_pipeline.py`, `review.py`, `audit.py` |
| `scripts/agent/` | гейт и конвейер: `check.sh`, `hygiene.py`, `audit.py`, `review.py`, `red_green.sh`, `runner.py`, `autonomy.py`, `learn.py`, `status.py`, `task_packet.py`, `queue_issue.py`, `slot-run.sh` | `scripts/agent/tests/` |
| `scripts/agent/tests/` | unittest конвейера и контрактов (без сети) | `python3 -m unittest discover -s scripts/agent/tests -p 'test_*.py'` |
| `scripts/ci-scope.py` | path-aware классификация diff для CI | `test_pipeline.py` (класс `PathAwareCITest`) |
| `.github/workflows/` | обязательные workflow-ы (`ci.yml`, `compact.yml`, `agent-guard.yml`, `automerge.yml`, …) | `audit.py` (workflow.dead_script), `test_pipeline.py` |
| `CHANGELOG.md` | пользовательские изменения | C12 |

## 2. Rust workspace (`rust/`)

Общие правила тестов: inline `#[cfg(test)] mod tests`, файлы `tests.rs` рядом с
модулем, интеграционные в `rust/<crate>/tests/`. Обязательные в гейте —
`nfqws2-core`, `nfqws2-store`, `nfqws2-awg-rules` (C10).

| Путь | Пакет / модуль | Ответственность | Где тесты |
|---|---|---|---|
| `rust/panel` | `nfqws2-strategy` | HTTP API (axum), встраивание UI, маршруты подсистем, фичи `compact`/`embedded-*`; модули `awg_profiles`, `awg_rules`, `engine`, `dnsserver`, `dns`, `geo`, `blockcheck`, `runs`, `tgws`, `trace`, `backup`, `blobs`, `settings`, `editor`, `portforward`, `arpblock`, `socks5`, `http`, `cli`, `preflight`, `packages`, `modules` (реестр модулей: `registry.rs`, `state.rs`, `storage.rs`, `install.rs`, `http.rs`) | `rust/panel/src/**/tests.rs`, `rust/panel/src/tests.rs`, `rust/panel/tests/cli.rs`, `scripts/test-rust-panel.py`, `scripts/test-rust-tgws.py`, `scripts/test-rust-runs.py` |
| `rust/awg-profile` | `nfqws2-awg-profile` | профиль AWG (`conf.rs`, `peers.rs`, `view.rs`, `vpn.rs`, `warp.rs`), клиент/супервизор (`client/`, `client/linux.rs`, `client/supervisor.rs`, `client/linux/receipt.rs`, `client/nested.rs`, `client/connection_check.rs`), деплой (`deploy.rs`, `deploy/`), прошивочные `nwg*` (`firmware.rs`), ядро (`kernel.rs`), runtime (`runtime.rs`), восстановление (`recovery.rs`), SSH-клиент (`remote.rs`) | `rust/awg-profile/src/tests.rs`, `rust/awg-profile/src/client/nested/tests.rs`, `rust/awg-profile/src/client/linux/receipt/tests.rs`, `rust/awg-profile/src/deploy/tests.rs`, `rust/awg-profile/tests/data/` |
| `rust/awg-rules` | `nfqws2-awg-rules` | политика (`model.rs`, `policy.rs`, `strict.rs`, `sources.rs`, `transfer.rs`), идентичность/refs (`identity.rs`), ядро и receipt (`kernel.rs`, `kernel/plan.rs`, `kernel/journal.rs`, `kernel/fw4.rs`, `kernel/handoff.rs`, `kernel/active_replacement.rs`, `kernel/acceleration.rs`, `kernel/mtu_edit.rs`, `kernel/mss.rs`, `kernel/learning.rs`), наблюдения (`observed.rs`, `discoveries.rs`) | `rust/awg-rules/src/tests.rs`, `rust/awg-rules/src/kernel/tests.rs`, `rust/awg-rules/src/kernel/tests/`, `rust/awg-rules/src/discoveries/tests.rs`, `rust/awg-rules/tests/fixtures/` |
`rust/panel/src/modules/` | `nfqws2-strategy` (модуль `modules`) | реестр модулей: `registry.rs` (`Module`, `ModuleKind`, `REGISTRY`), `state.rs` (детект статуса), `storage.rs` (`<data>/modules.json`), `install.rs` (файловая установка/откат), `http.rs` (`/api/modules*`) | встроенные тесты модулей `modules::*`; `scripts/test_module_registry.py`, `scripts/agent/tests/test_design_module_registry.py` |
| `rust/store` | `nfqws2-store` | атомарная запись JSON, блокировки, `ConfigFile`, защищённые документы, runtime-файлы | `rust/store/src/lib.rs` (встроенные тесты) |
| `rust/config` | `nfqws2-config` | пути Entware/OpenWrt, `platform(root)`/`Firmware`, runtime-конфиг, разбор shell-конфигов | `rust/config/tests/compat.rs` |
| `rust/core` | `nfqws2-core` | procfs-метрики (CPU, память, uptime) | `rust/core/src/tests.rs`, `rust/core/tests/fixtures/proc/` |
| `rust/router-command` | `nfqws2-router-command` | трейт `Runner`, `System`, ограничение вывода/времени | `rust/router-command/src/lib.rs` (тесты) |
| `rust/dns` | `nfqws2-dns` | DNS-кеш и wire-формат | `rust/dns/src/tests.rs` |
| `rust/openwrt-dns` | `nfqws2-openwrt-dns` | владение DNS-опциями OpenWrt (UCI) | `rust/openwrt-dns/src/tests.rs`, `rust/openwrt-dns/tests/fixtures/` |
| `rust/geo` | `nfqws2-geo` | GeoIP/GeoSite: сканирование, запросы, CLI | `rust/geo/src/tests.rs`, `rust/geo/tests/compatibility_test.go` |
| `rust/monitor` | `nfqws2-monitor` | журналы, соседи, сеть, система, хранилище | `rust/monitor/src/net_tests.rs`, `rust/monitor/src/system_tests.rs`, `rust/monitor/tests/logs.rs` |
| `rust/runs` | `nfqws2-runs` | отчёты прогонов, матрица/измерения | `rust/runs/tests/reports.rs` |
| `rust/service-strategies` | `nfqws2-strategies` | компиляция профилей NFQWS2 по сервисам/зонам (без I/O) | встроенные тесты модулей `profiles.rs`, `zones.rs` |
| `rust/blockcheck` | `nfqws2-blockcheck` | пробы BlockCheck, firewall | `rust/blockcheck/tests/isolation.rs` |
| `rust/mihomo` | удалён | обвязка внешнего mihomo (Go); удалена change `rust-multiprotocol`, протоколы перенесены в `nfqws2-proxy` | — |
| `rust/proxy` | `nfqws2-proxy` | чистый Rust-клиент VLESS (TLS/REALITY), Trojan, Shadowsocks AEAD, Hysteria2; SOCKS5/HTTP inbound, TPROXY 7893 | `rust/proxy/src/**/tests.rs` |
| `rust/auth` | `nfqws2-auth` | аккаунты, пароли, сессии | `rust/auth/src/tests.rs` |
| `rust/backup` | `nfqws2-backup` | архивы SLBAK1 | `rust/backup/tests/compat.rs` |
| `rust/blobs` | `nfqws2-blobs` | архивы и TLS-блоки | `rust/blobs/src/tests.rs` |
| `rust/tgws`, `rust/tgws-config`, `rust/tgws-transport` | `nfqws2-tgws*` | MTProto/SOCKS5 WS-транспорт, конфиг, пул, inbound/relay, TLS-записи | `rust/tgws/src/tests.rs`, `rust/tgws/tests/trust_startup.rs`, `rust/tgws-transport/src/socks_tests.rs` |
| `rust/tls-record`, `rust/tls-roots` | `nfqws2-tls-*` | валидация TLS-записей и корневых сертификатов | встроенные тесты |
| `rust/router-ssh` | `router-ssh` | SSH-клиент для деплоя/диагностики | `rust/router-ssh/tests/cli.rs` |
| `rust/tools` | `nfqws2-tools` | общий мультибинарник-диспетчер | `rust/tools/tests/commands.rs` |
| `rust/trace` | `nfqws2-trace` | трассировка устройств, потоков, AWG | `rust/trace/src/tests.rs` |
| `rust/sysinfo` | `nfqws2-sysinfo` | CLI-вывод метрик | `rust/sysinfo/tests/cli.rs` |

## 3. Frontend, упаковка, платформенные скрипты

| Путь | Ответственность | Где тесты |
|---|---|---|
| `frontend/` | React+Vite UI (`src/` — компоненты, `features/`, `lib/`, `providers/`), сборка compact в `scripts/` (`compact-bundle.mjs`, `inline-bundle.mjs`, `stage-compact.mjs`) | `frontend/scripts/test.mjs` (запускает `*.test.ts(x)/mjs` в `src/` и `scripts/`), `frontend/scripts/audit-security.test.mjs`, `frontend/scripts/inline-bundle.test.mjs`, `npm run build:compact` |
| `packaging/` | установщик/обновление/удаление (`install.sh`, `update.sh`, `uninstall.sh`, `bootstrap.sh`), пакеты `compact/`, `openwrt/` | `packaging/test-*.sh`, `packaging/openwrt/verify_index.py` |
| `scripts/` | сборка фидов и бинарей (`build-rust-compact.sh`, `build-compact.sh`, `build-compact-feed.py`, `build-rust-full.py`, `build-openwrt-feed.sh`, `publish-rust-feed.sh`, `release-notes.sh`, `rust-mips-cc.py`), проверки | `scripts/test-compact-feed.py`, `scripts/test-rust-full.py`, `scripts/test-install-site.py`, `scripts/test-openwrt-rootfs.sh`, `scripts/rust-route-coverage.py` |
| `scripts/build-install-site.py` | зеркало релизов для install-only Pages | `scripts/test-install-site.py`, `packaging/test-download-fallback.sh`, `packaging/test-bootstrap.sh` |

## 4. Legacy и generated (не редактировать)

| Путь | Статус |
|---|---|
| `cmd/`, `internal/`, `*.go`, `go.mod`, `go.sum` | legacy-Go, read-only (C2); 633 `.go`-файла в индексе |
| каталоги сборки: dist, target, frontend/node_modules, internal/server/web (появляются после сборки) | generated, не коммитить (C3) |
| данные роутера (`awg*.json`, `store*.json`, дампы) | не коммитить (C16), см. `docs/runbook-secrets.md` |
