# Стратегия тестирования (живой дизайн)

Источник истины о том, что обязано быть зелёным, — `docs/contracts.md`
(C7–C11, C19) и `scripts/agent/check.sh`; этот файл объясняет уровни, правила
фикстур и доказательство изменений. При расхождении побеждают контракты и
конфигурация CI (`.github/workflows/ci.yml`, `.github/workflows/compact.yml`).

## 1. Уровни проверок

| Уровень | Что проверяет | Где и чем запускается |
|---|---|---|
| Unit (герметичные) | чистая логика без ОС/сети: `nfqws2-core`, `nfqws2-store`, `nfqws2-awg-rules` | `cargo test --locked -p nfqws2-core -p nfqws2-store -p nfqws2-awg-rules` (C10, ci job `rust`) |
| Unit в крейтах панели | `awg-profile`, `config`, `panel` и др.; часть требует реального NFQUEUE/iptables/netns | `cargo test --workspace --locked --offline` в `test-host` (`ubuntu-latest`, `.github/workflows/compact.yml`); известные средовые падения — `docs/ci-known-failures.md` |
| Подставной раннер (моки) | поведение команд роутера без запуска утилит | реализация `nfqws2_router_command::Runner` в тестах (`System`, `KernelMock`, тестовые `Runner` в `awg-profile`/`awg-rules`); фикстуры `/sys`, `/proc` во временных каталогах |
| Интеграция процесса панели | HTTP API, сборка, изоляция состояния, запуск/остановка | `scripts/test-rust-panel.py`, `scripts/test-rust-runs.py`, `scripts/test-rust-tgws.py`, `scripts/test-rust-full.py` (в `test-host` с таймаутами и дедлайном чтения stderr) |
| Упаковка | фиды, скрипты установки/обновления, bootstrap | `scripts/test-compact-feed.py`, `packaging/test-*.sh`, `scripts/test-install-site.py`; в `test-host`/`install-site` |
| Frontend | юнит-тесты UI (`node --test` через esbuild), сборка `compact` | `cd frontend && npm test && npm run build:compact` (C11, ci job `frontend`) |
| Кросс-сборка | сборка под архитектуры роутеров | `test-arm64`/`test-armv7`/`test-standalone`/`openwrt` — только тег `v*` или `workflow_dispatch`; `mips` (`mipsel`) — в обычном `test` |
| Живой стенд | реальный роутер Keenetic KN-1010 / OpenWrt chroot | вручную по команде владельца (AGENTS.md §7), диагностика read-only по умолчанию; результаты — в журнал находок |

## 2. Обязательное доказательство red→green

Новый тест на исправление/поведение обязан быть доказан до PR:

```sh
scripts/agent/red_green.sh --task <slug> --cmd '<команда теста>'
```

- Скрипт создаёт отдельный worktree на базе (`origin/n2s` или `--base`),
  прогоняет команду **без фикса** — она обязана упасть (`red_failed=true`), и
  прогоняет ту же команду **с фиксом** — обязана пройти (`green_passed=true`).
- Результат — `agents/evidence/<slug>.json`; его проверяет
  `scripts/agent/review.py` (C19) вместе с `SELF_REVIEW:` и границами diff.
- Тест, который проходит и на базе, доказательством не является (повторная
  попытка, затем эскалация). `red_green.sh` хвосты логов пишет через JSON-
  экранирование и с `timeout` (`RG_TIMEOUT`).

## 3. Правила фикстур

- Никаких секретов и реальных данных роутера в репозитории: ключи, PSK,
  пароли `conn`, `awg.json`/`store*.json` с живого устройства запрещены (C1,
  C3, C16). Для фикстур — синтетические ключи/адреса и `*.test`/`example.test`.
- Фикстуры — в `rust/<crate>/tests/` или `tests/data/` (например
  `rust/awg-profile/tests/data/`, `rust/awg-rules/tests/fixtures/`,
  `rust/core/tests/fixtures/proc/`), только необходимый минимум.
- Ожидания совместимости с Go сверяются с Rust-кодом и тестами, а не с
  историческим поведением (урок L-024).
- Запуск процессов из фикстур — с дедлайном и сбором stderr (урок L-027);
  ожидание рестарта панели — не короче graceful shutdown.
- Изоляция состояния: tests панели используют временный каталог через
  `N2S_DATA`/`N2S_MODULE_DIR`; `test-host` задаёт `N2S_MODULE_DIR` в
  `$RUNNER_TEMP/n2s-modules`.

## 4. Требования к тестам изменений

1. Сначала существующий тест или новый красный тест, потом минимальный фикс.
2. Не удалять тесты, не добавлять `#[ignore]`, не ослаблять `-D warnings`
   и не править гейт под красный результат (AGENTS.md §5; аудит
   `tests.ignored.growth`/`todo.growth`).
3. Проверять ровно ту сборку, что собирает продукт: `cargo clippy --locked
   --all-targets -- -D warnings` и compact-фичу
   `cargo check --locked --no-default-features --features nfqws2-strategy/compact
   -p nfqws2-strategy` (C8, C9; урок L-001).
4. Нетривиальная логика (ветвление, парсер, файловые операции, контракт)
   оставляет юнит-тест; тривиальные правки — нет.
5. Юнит-тесты Python-конвейера — `scripts/agent/tests/test_*.py` (stdlib
   `unittest`, без сети); запускаются в `scripts/agent/check.sh --fast`.
6. UI-изменения проходят функциональную проверку в браузере по `ui-checklist`
   (состояния загрузки/пусто/ошибка, 375/768/1280 без overflow, клавиатура и
   reduced-motion) — как отдельный шаг, не вместо юнит-тестов.

## 5. Проверка результата, а не кода возврата

«Success» шага или HTTP 200 — не доказательство: проверяй артефакт (файл
evidence, JSON отчёта, собранный пакет/фид, видимый ответ API/UI). Ошибка
сохранения вывода обязана падать громко, а не оставлять пустой артефакт.
