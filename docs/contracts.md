# Контракты репозитория

Паспорт проекта и карта документов — `PROJECT.md`.

Машиночитаемый список инвариантов. У каждого — ID, формулировка и **проверка**
(команда, которая падает при нарушении). Контракт без проверки — не контракт.
Гейт `scripts/agent/check.sh` исполняет всё, что помечено ✔.

| ID | Инвариант | Проверка | Автолечение |
|---|---|---|---|
| C1 | В отслеживаемых файлах нет приватных ключей/паролей/токенов | `hygiene.py` (diff-скан) ✔ | нет — эскалация владельцу |
| C2 | Legacy-Go (`cmd/**`, `internal/**`, `*.go`, `go.mod`, `go.sum`) не редактируется | `hygiene.py` ✔ | нет |
| C3 | В коммит не попадают generated-пути и файлы > 2 МБ | `hygiene.py` ✔ | нет |
| C4 | Shell-скрипты синтаксически валидны и с LF | `sh -n` ✔ | `git add --renormalize` |
| C5 | YAML в `.github/workflows` и `docker-compose` — валидный YAML | `hygiene.py` ✔ | нет |
| C6 | Python-скрипты компилируются | `py_compile` ✔ | нет |
| C7 | `cargo fmt --all -- --check` | ci + gate ✔ | `cargo fmt --all` |
| C8 | `cargo clippy --locked --all-targets -- -D warnings` | ci + gate ✔ | нет |
| C9 | Роутерная сборка собирается: `cargo check --locked --no-default-features --features nfqws2-strategy/compact -p nfqws2-strategy` | ci + gate ✔ | нет |
| C10 | Герметичные юнит-тесты: `cargo test --locked -p nfqws2-core -p nfqws2-store -p nfqws2-awg-rules` | ci + gate ✔ | нет |
| C11 | Фронтенд: `npm test` и `npm run build:compact` | ci + gate ✔ | нет |
| C12 | Изменения в `rust/`/`frontend/` сопровождаются записью в `CHANGELOG.md` | `hygiene.py` ✔ | нет |
| C13 | Каждый change в `openspec/changes/*/` имеет `proposal.md` + `tasks.md` с чекбоксами | `hygiene.py` ✔ | нет |
| C14 | В сообщениях коммитов нет AI-атрибуции (`Co-Authored-By`, `Generated with …`) | `hygiene.py` + `.githooks/commit-msg` ✔ | нет |
| C15 | Коммиты подписаны личностью владельца (`mytab0r`) | `hygiene.py` (warning) | нет |
| C17 | Пакет задачи (`agents/tasks/*.md`) содержит разделы «Контекст», «Что сделать», `allowed_paths` и не содержит слов-триггеров ресёрча («исследуй», «выясни», «разберись») | `hygiene.py` ✔ | нет |
| C16 | Данные с роутера (`awg*.json`, `store*.json`, дампы) не отслеживаются | `hygiene.py` (warning до чистки) | план в `docs/runbook-secrets.md` |
| C18 | PR мержится только автоматически и только при зелёном гейте (`rust`+`frontend`+`contracts`+`test` на `n2s`, все проверки на `main`); ручной мерж не требуется, отсутствующая проверка = не мержим | `.github/workflows/automerge.yml` ✔ | нет |
| C19 | Ревью автоматическое (`scripts/agent/review.py`): self-review `SELF_REVIEW:`, scope/allowed_paths (раннер всегда; CI — если есть `agents/tasks/<slug>.md`), evidence red→green, `check.sh --fast` | `review.py` + `test_review_gate_*` ✔ | нет |
| C19 | Пул агентов работает только в отдельных worktree `worktrees/slot-N`; главное дерево — территория сессий, задачи в пересекающихся областях одновременно не берутся | `autonomy.py` (flock слотов + `conflicting()`) ✔ | нет |
| C20 | Изменённый change-план (`openspec/changes/<slug>/{proposal,design}.md` из diff) содержит раздел «Рассмотренные варианты» (или аналог: «Альтернативы», «Варианты и выбор», «Alternatives»); старые планы без раздела — warn в `audit.py` (`openspec.no_research.<slug>`) | `hygiene.py` (diff) ✔ + `audit.py` (warn) | нет |
| C21 | Машинозависимые значения (локальные IP, uuid окружения, личный домен, путь хоста) не хардкодятся в добавленном коде `.py/.sh/.yml` — читаются из окружения (`/opt/hermes-ops/agent.env`); осознанное исключение — комментарий `machine-scan: allow` | `hygiene.py` ✔ + `test_hygiene_machine` | нет |
| C22 | Релиз только через каналы: ветка = канал (`n2s` → dev-сборка в `gh-pages/dev/` без тега, `main` → stable в `gh-pages/stable/` + `root/`, тег `vX.Y.Z`, GitHub Release); версии только `X.Y.Z` из `VERSION`, тег ставит только CI; ручные теги и публикация с локальной машины запрещены; стабильная версия попадает в `main` только через PR релиз-менеджера (`scripts/agent/release.py`) | `rust-release.yml` ✔ + `test_release.py` | нет |

## Инварианты данных панели (проверяются на устройстве, не в CI)

| ID | Инвариант | Где |
|---|---|---|
| D1 | При существующем `rust_static_routing` флаг `config.routing.active=true` стоит только у профилей из `targets`/`committed_targets`/`disabled_replacements` | `awg-profile/src/client.rs::standalone_ex` |
| D2 | Адрес туннеля (`peers[0].address`) не занят другим интерфейсом | `awg-profile/src/client/linux.rs::check_path` |
| D3 | Ни один профиль с включёнными зонами не может существовать вне политики без явного `disabled_replacements` | `awg-rules::policy::write` |
| D4 | Журнал receipt (`awg-static-ipv4.json`) согласован с `awg.json` (targets ↔ active) | `awg-rules/src/kernel.rs` |

D-инварианты не должны «отказывать операции» — их должна приводить в норму
подсистема самолечения (см. `openspec/changes/rust-awg-selfheal/`).

## Матрица выбора движка AmneziaWG (пункт 4.2.1 change `rust-awg-engine`)

| Платформа | Нативный путь прошивки (ndm + xt_WGOBFS) | Ядро (kmod-amneziawg) | Движок (`engine`) | Причина (`reason`) |
|---|---|---|---|---|
| Keenetic (ndm) | да | — | `native-firmware` | используется нативный путь прошивки; собственный движок не запущен |
| Keenetic (ndm) | нет | — | `rust-userspace` | выбран встроенный Rust-движок (при наличии артефакта `n2s-awg-engine`) |
| OpenWrt | — | да | `kernel` | загружен `kmod-amneziawg` |
| OpenWrt | — | нет | `rust-userspace` | выбран встроенный Rust-движок (при наличии артефакта) |
| любая | нет | нет | `none` | движок недоступен / артефакт отсутствует |

Поле `engine` и причина `reason` отдаются в `GET /api/awg2` рядом с `native` (см.
`rust/awg-profile/src/runtime.rs::engine_for`). При `NativeFirmware` явно указано,
что свой движок не запущен; конфликт занятых имён `nwg*`/ядра — ошибка выбора, а не
тихий fallback.

## Как добавить контракт

1. Сформулируй инвариант одной строкой и подумай, чем он может быть проверен
   автоматически. Нет проверки — это не контракт, а пожелание.
2. Добавь проверку в `scripts/agent/hygiene.py` (или в `check.sh`), CI-джоб
   `agent-guard` подхватит её автоматически.
3. Впиши строку в таблицу выше с ID `C17`, `C18`…
