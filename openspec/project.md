# Проект: nfqws2-strategy

Паспорт проекта и карта документов — `PROJECT.md`.

Базовый контекст, который нужен до чтения любого change-плана.
Цель — `docs/goal.md`. Правила для агентов — `AGENTS.md`. Инварианты — `docs/contracts.md`.

## Что это

Сверхлёгкая полностью Rust-панель для роутеров Keenetic (Entware на USB) и
OpenWrt от 256 МБ ОЗУ (аналог Zapret Manager):
- управление пакетами/модулями (проверка, доустановка, вкл/выкл, настройка);
- разбор и применение стратегий `nfqws2` как есть (desync);
- подключения множества протоколов; маршрутизация по `.dat`-спискам geosite/geoip;
- профили AmneziaWG (AWG): нативный путь прошивки при поддержке ею амнезийных
  параметров, иначе Rust userspace-движок;
- DNS-фильтр, GeoIP/GeoSite, BlockCheck, Telegram MTProto.
Не-Rust бинари и пакеты в поставку не входят (Rust-only).

Живая реализация — **Rust** (`rust/`, workspace с крейтами), фронтенд —
React+Vite (`frontend/`, сборка в один файл `internal/server/web/index.html`).
Go-дерево (`cmd/`, `internal/`, 117k строк) — legacy, в продукт не входит,
правки запрещены (контракт C2).

## Архитектура (карта для агента)

| Крейт | Ответственность |
|---|---|
| `rust/awg-profile` | модель профиля AWG, `client.rs` (запуск/остановка), `client/linux.rs` (адреса, интерфейсы), `doctor/` (появ. самолечение) |
| `rust/awg-rules` | правила маршрутизации, kernel-мост, receipt |
| `rust/core` | ядро конфигов и стратегий |
| `rust/store` | атомарное хранилище (`awg.json`, `store*.json`), транзакции |
| `rust/panel` | HTTP API и встраивание UI |
| `rust/dns`, `rust/geo`, `rust/monitor`, `rust/runs`, `rust/trace`, `rust/auth`, `rust/tools` | подсистемы панели |
| `packaging/`, `scripts/` | установщик, сборка фидов, релиз |
| `agents/` | конвейер агентов и память |

## Формат данных

`awg.json` — корневой документ хранилища: `active_id`, `servers[]`, `routing`,
`routing_revision`, `connection_refs`. Профиль: `config` (ключи, obf,
`peers[]`), `routing.active`. Изменение формата — только через change-план и
запись в `CHANGELOG.md`.

## Как проверять

```sh
scripts/agent/check.sh --fast   # 10 c: гигиена, секреты, запретные пути
scripts/agent/check.sh          # + fmt, clippy, compact-сборка, тесты, frontend
```

## Что уже решено (не пересматривать без эскалации)

- `agents/memory/decisions/0001-agent-pipeline.md` — конвейер агентов.
- `openspec/changes/rust-awg-selfheal/` — самолечение инвариантов AWG (фазы 0–4).
- `docs/rust-migration-contract.md` — контракт миграции Go→Rust.
