# PROJECT.md — паспорт проекта

Входная точка для человека и агента. Отвечает на вопросы: зачем проект, где его
границы, что уже решено, где что лежит и как проверить изменение. Глубже:
`docs/goal.md` (цель и Definition of Done), `docs/contracts.md` (инварианты),
`openspec/project.md` (контекст спецификаций), `openspec/design/` (живой дизайн).

## 1. Цель

`nfqws2-strategy` — **сверхлёгкая полностью Rust-панель** управления
Keenetic (Entware) и OpenWrt (от 256 МБ ОЗУ), аналог Zapret Manager для роутеров:
ставит, доустанавливает, включает/выключает и настраивает пакеты и модули,
подключения множества протоколов, маршрутизацию по `.dat`-спискам (geosite/geoip),
стратегии `nfqws2` (используется как есть), туннели AWG, DNS-фильтр, BlockCheck,
прогоны стратегий, TGWS.

**Rust-only:** в поставке нет бинарей и пакетов не на Rust — legacy Go
(`amneziawg-go`, Mihomo, Go-панель) не входит в продукт. AWG: если прошивка
поддерживает амнезийные параметры — используется нативный путь прошивки; если
нет — Rust userspace-движок.

Целевое состояние (подробно и с критериями G1–G10 — `docs/goal.md`): рабочая
**Rust-панель `n2s-compact`** на живом роутере, установка и обновление из фида
одним пакетом `nfqws2-strategy-compact`, автономный агентский конвейер и
накопление знаний.

## 2. Границы

**Входит:**
- Rust-панель и её модули (`rust/`, 27 крейтов), React+Vite интерфейс (`frontend/`);
- установщик, сборка фидов и релизные скрипты (`packaging/`, `scripts/`);
- инженерный процесс: контракты, гейт, конвейер агентов, openspec (`agents/`,
  `openspec/`, `docs/`).

**Не входит:**
- правка конфигурации KeeneticOS (`ndmc`, `interface WireguardN`) без отдельной
  команды владельца;
- legacy-Go (`cmd/`, `internal/`, `*.go`, `go.mod`, `go.sum`) — read-only;
- свой криптокод WireGuard/AmneziaWG: используются готовые движки;
- автоматические необратимые действия: релиз, деплой, ротация ключей — только
  явный вызов владельца.

## 3. Стейкхолдеры

| Стейкхолдер | Интерес | Роль |
|---|---|---|
| Владелец (`mytab0r`) | рабочая панель на Keenetic KN-1010 и OpenWrt | цель, секреты, живые устройства, необратимые решения |
| Пользователи панели | стабильный обход, сохранность настроек и ключей | принимают изменения через релизный фид |
| Агенты (любая модель) | однозначные правила и проверяемый результат | code, тесты, openspec, память |
| CI и автономный пул | зелёный гейт без человека | `scripts/agent/check.sh`, workflow-ы, раннер на proxmox |

## 4. Ограничения

- Платформы: Keenetic с Entware (os `mipsel`/`arm64`/`armv7`), OpenWrt; сборка
  для роутера — фича `nfqws2-strategy/compact`.
- Гейт перед коммитом — `scripts/agent/check.sh --fast`, перед PR — полный
  `scripts/agent/check.sh`; красный гейт = нет коммита и PR.
- Секреты не покидают файл/устройство; в публичный git не попадают данные
  роутера (`docs/runbook-secrets.md`).
- Коммиты подписаны `mytab0r`, без AI-атрибуции; документация и отчёты — по-русски.
- Прямые правки на живом роутере запрещены, кроме отдельной команды владельца;
  диагностика по умолчанию read-only (AGENTS.md §7).
- **Только Rust:** запрещено добавлять в поставку/фид/модули бинари и пакеты не
  на Rust. Исключение — `nfqws2`, используемый как есть.
- **Перед запуском тяжёлой работы проверить, можно ли делегировать на G1zm0**
  (решение владельца 23.12; правила — `agents/roles/orchestrator.md`,
  `docs/research-policy.md`).
- Изменение публичного API или формата `awg.json` — только через change-план и
  запись в `CHANGELOG.md`.

## 5. Ключевые решения

| Решение | Где зафиксировано |
|---|---|
| Rust — живая реализация, Go — legacy read-only | `docs/rust-migration-contract.md`, `docs/rust-native.md`, `docs/contracts.md` C2 |
| Основная цель: полностью Rust-панель для роутеров от 256 МБ ОЗУ, без не-Rust бинарей; AWG — нативно прошивкой или Rust-движком | `docs/goal.md`, `agents/memory/decisions/0013-rust-only-goal.md` |
| Конвейер агентов: audit → plan → implement → verify → review → integrate → learn | `agents/memory/decisions/0001-agent-pipeline.md`, `agents/pipeline.yml` |
| Непрерывность: автономный пул, salvage, авто-ревью | `agents/memory/decisions/0002-continuity-and-auto-review.md`, `docs/agent-autonomy.md` |
| Обязательный CI-гейт `test` и изоляция тестов панели | `agents/memory/decisions/0003-ci-test-gate-and-panel-isolation.md`, `0004-test-required-gate.md` |
| Path-aware CI при сохранении имён обязательных check-run | `agents/memory/decisions/0005-path-aware-ci.md`, `scripts/ci-scope.py` |
| AWG: детект платформы, ядро `kmod-amneziawg` с пробой вместо таблицы версий, userspace-движок `awgtun-cli` (Rust), OpenWrt-first | `openspec/changes/rust-awg-openwrt/`, `docs/rust-native.md` |
| mihomo (Go) — удалён с изменением `rust-multiprotocol`; протоколы VLESS/REALITY, Trojan, Shadowsocks, Hysteria2 перенесены в крейт `nfqws2-proxy` (`rust/proxy`) | `openspec/changes/rust-multiprotocol/`, `rust/proxy/`, `rust/panel/src/proxy.rs` |
| Инвариант вместо запрета: doctor и лечение данных AWG, а не отказ операций | `openspec/changes/rust-awg-selfheal/`, `docs/contracts.md` D1–D4 |
| Автомерж только при зелёном гейте; автоматическое ревью | `docs/contracts.md` C18, C19; `docs/agents-pr-policy.md` |
| Сначала ресёрч, потом решение | `docs/research-policy.md`, `docs/capabilities.md` |
| Тяжёлое/нелокальное делегируется на G1zm0, если proxmox перегружен или занят | `agents/roles/orchestrator.md`, `scripts/agent/capacity.py` |

## 6. Карта проекта (где что живо)

Полная карта с тестами — `openspec/design/map.md`. Кратко:

| Путь | Статус | Что это |
|---|---|---|
| `rust/` | живой код | workspace: `panel` (`nfqws2-strategy`), `awg-profile`, `awg-rules`, `store`, `core`, `config`, `dns`, `monitor`, `runs`, `geo`, `auth`, `trace`, `tgws*`, `tools`, `proxy` (`nfqws2-proxy`: VLESS/REALITY, Trojan, Shadowsocks AEAD, Hysteria2) и др. |
| `frontend/` | живой код | React+Vite UI, сборка в один файл для `compact` |
| `packaging/`, `scripts/` | живой код | установщик, сборка фидов/пакетов, релизные и CI-скрипты |
| `agents/` | конвейер | роли, пакеты задач, уроки, ADR, эскалации, evidence |
| `openspec/` | спецификации | `changes/<slug>/` (планы изменений), `design/` (постоянный дизайн), `project.md` |
| `docs/`, `PROJECT.md` | контракты и вход | цель, контракты, runbook-и, политики |
| `.github/` | CI | обязательные workflow-ы и шаблон PR |
| `cmd/`, `internal/`, `*.go`, `go.mod`, `go.sum` | LEGACY, read-only | старая Go-реализация; правки запрещены |
| каталоги сборки (dist, target, node_modules), `internal/server/web/` | GENERATED | руками не править, не коммитить |

Архитектура — `openspec/design/architecture.md`, форматы данных —
`openspec/design/data-model.md`, тесты — `openspec/design/testing.md`.

## 7. Инварианты

Реестр и проверки — `docs/contracts.md`:
- C1–C20 — машинные контракты (секреты, запретные пути, сборка, тесты,
  CHANGELOG, openspec, атрибуция, пакеты задач, автомерж, review, пул,
  раздел «Рассмотренные варианты»);
- D1–D4 — инварианты данных панели на устройстве (согласованность
  `awg.json` и receipt маршрутизации); их нормализует самолечение, а не отказ.

## 8. Как проверять

```sh
scripts/agent/check.sh --fast   # гигиена, секреты, запретные пути, синтаксис, агентские тесты
scripts/agent/check.sh          # + fmt, clippy, compact-сборка, герметичные тесты, frontend
python3 scripts/agent/audit.py  # находки: blocker/warn/info в agents/audit-report.json
python3 scripts/agent/status.py # панель прогресса → STATUS.md
```

Новое поведение доказывается red→green: `scripts/agent/red_green.sh --task <slug>
--cmd '<команда>'` пишет `agents/evidence/<slug>.json`. «Команда прошла» —
не доказательство без проверки результата.

## 9. Как ставить задачи и делегировать

1. Идея или находка → change-план в `openspec/changes/<slug>/` (`proposal.md`,
   `design.md`, `tasks.md`); перед решением — ресёрч по `docs/research-policy.md`
   с разделом «Рассмотренные варианты».
2. Изменение дизайна системы обновляет соответствующий файл `openspec/design/*`
   в том же PR, что и код.
3. Пакет задачи — `agents/tasks/<slug>.md` по шаблону
   `agents/tasks/TEMPLATE.md`: контекст предзаполнен, `allowed_paths` указаны,
   слов-триггеров ресёрча нет.
4. Агент работает в своей ветке `task/<slug>` и (для пула) отдельном worktree;
   основной сессии — оркестрация и решения, исполнение — субагенты.
5. Не выводится из репозитория и меняет контракт/стоимость/доступы → эскалация
   `agents/escalations/E-<slug>.md` (`STATUS: OPEN`), конвейер не блокируется.
6. Новое знание → урок в `agents/memory/lessons.md` («Правило» и «Проверка»),
   архитектурное решение → ADR в `agents/memory/decisions/`.

## 10. Порядок чтения

1. `PROJECT.md` (этот файл).
2. `openspec/design/map.md` — куда идти с задачей.
3. `docs/goal.md`, `docs/contracts.md`.
4. `AGENTS.md` — правила работы и гейт.
5. Change-план `openspec/changes/<slug>/` и затронутые `openspec/design/*`.

## 11. Как принимаем решения

Эти принципы старше локальных предпочтений и применяются при любой задаче
(включая выбор библиотеки, инфраструктуры, формата процесса):

- **Сначала поиск, потом своё.** Не выдумываем: ~95% того, что нужно, уже
  существует — в репозитории, в стандартной библиотеке/платформе, в открытом
  доступе. Сначала ищем готовое и проверяем применимость; своё пишем только
  когда поиск ничего не дал.
- **Берём суть, не копируем.** Из чужого решения/статьи/проекта берём идею и
  принцип, а не код целиком; адаптируем к нашим ограничениям и ссылаемся на
  источник в ADR/change-плане.
- **Никакого хардкода, один источник правды.** Значение живёт в одном месте
  (конфиг/константа/файл), остальные ссылаются на него — без дублирующих
  списков, зашитых путей, адресов и параметров.
- **Наращиваем экспертизу агентов.** Найденное правило превращается в урок
  (`agents/memory/lessons.md`), решение — в ADR, знание — в навык/документ;
  так следующий агент не наступает на те же грабли.
- **Используем готовую бесплатную инфраструктуру.** Если у проекта уже есть
  креды (например Cloudflare) и бесплатного тарифа с достаточными лимитами
  хватает — берём его, а не городим своё серверное решение. Платный/свой
  сервер — только когда лимиты реально не покрывают задачу, с обоснованием.

Модель процесса (спеки → сущности → GitHub, баг-репорты, прозрачность) —
`docs/process-model.md`.
