# Политика релизов: каналы dev/stable и версии X.Y.Z

Ветка = канал. Версию публикует CI по факту попадания коммита в ветку; теги руками
не ставятся. Контракт — C22 в `docs/contracts.md`.

## Каналы

| Канал | Ветка | Куда публикуется | Тег / Release |
|---|---|---|---|
| dev | `n2s` | `gh-pages/dev/mipsel-3.4_kn/` | нет |
| stable | `main` | `gh-pages/stable/mipsel-3.4_kn/` + `root/mipsel-3.4_kn/` (алиас) | `vX.Y.Z` + GitHub Release Latest |

- `main` — только стабильные релизы; правки идут в `n2s` и попадают в `main` через PR
  релиз-менеджера.
- Установка канала: `N2S_CHANNEL=dev|stable` для `install.sh`/`update.sh` (по умолчанию
  `stable`). Старые конфиги с root-фидом `gh-pages/mipsel-3.4_kn` мигрируются в
  `stable/` при установке; root-каталог продолжает обновляться как алиас stable.

## Версии

- Только `X.Y.Z` (SemVer, три числа). Никаких `ea`, `+rustNN`, `-dev.N`.
- Единственный источник — файл `VERSION` в корне.
- Push в `n2s`: собирается dev-сборка с текущей `VERSION`, затем patch
  инкрементируется коммитом `version: X.Y.Z [skip-version]` (identity `mytab0r`).
  Сборка на этом коммите пропускается условием workflow.
- Выпуск stable: релиз-менеджер поднимает `VERSION` (по умолчанию текущее значение
  `n2s`, либо `--bump minor|major`), переносит `## [Unreleased]` в
  `## [X.Y.Z] - YYYY-MM-DD`, добавляет пустой `[Unreleased]`, открывает PR в `main`.
- После мержа в `main` workflow проверяет неизменяемость тега: если `vX.Y.Z` уже
  есть на другом коммите — fail; на том же — no-op (идемпотентный rerun). Иначе
  собирает, публикует `stable/`+`root/`, ставит тег и создаёт GitHub Release
  (`prerelease:false`, `make_latest:true`).
- Откат: `git revert` + новый patch-релиз. Теги не переиспользуются.

### Почему не `-dev.N` / `~dev.N`

Проверено на живом Keenetic (`opkg compare-versions`):
`2.0.1-dev.42 > 2.0.1` — истина, т.е. opkg считает `-dev` ревизией и ставит dev выше
stable; `2.0.1~dev.42 < 2.0.1` — истина, но `~` не валиден в strict semver и ломает
парсеры панели/OpenWrt (`rsplit_once('-')`). Поэтому dev-версии — те же `X.Y.Z`,
различаются только каналом публикации; релиз всегда выше предыдущего stable, а
следующий dev получает номер больше выпущенного.

## Релиз-менеджер

Роль — `agents/roles/release-manager.md`; скрипт — `scripts/agent/release.py`
(stdlib only):

```sh
python3 scripts/agent/release.py version            # текущая VERSION
python3 scripts/agent/release.py bump-push          # CI: +patch и push (n2s)
python3 scripts/agent/release.py release --dry-run  # план релиза
python3 scripts/agent/release.py release            # гейт, ветка release/X.Y.Z, PR в main
python3 scripts/agent/release.py sync               # main -> n2s, PR (разрешает CHANGELOG)
```

Запуск: когда набрался релизный план (запланированные пункты change-планов +
внеплановые изменения, включая dependabot с `target-branch: n2s`). Полный гейт
`scripts/agent/check.sh` гоняется до PR и повторно в CI на `main`.

## Bootstrap `main` (один раз)

В `main` пока нет `VERSION`, `ci.yml`, `automerge.yml` и `rust-release.yml`, и его
история не связана с `n2s` (`git merge` отвечает `refusing to merge unrelated
histories`). Пока bootstrap не сделан, stable-фид не обновляется: `gh-pages/stable/`
и `root/` остаются на старой схеме `2.0.0-ea-1+rust51`. Первый PR `n2s → main`
(релиз `2.1.x`) владелец мёржит вручную с разрешением несвязанных историй
(`--allow-unrelated-histories` или заменой содержимого `main` на `n2s`) — это
однократный bootstrap. После него `main` получает workflow, и дальше релизы идут
через автомерж по зелёным проверкам.

Фактический поток каналов (`update_channel` в `settings.json`, по умолчанию
`stable`; панель тянет `gh-pages/{stable,dev}/mipsel-3.4_kn`):

- `dev` — push в `n2s` → `rust-release.yml` собирает фид и публикует в
  `gh-pages/dev/`, затем инкрементит `VERSION` коммитом `[skip-version]`.
- `stable` — `release.py release` → PR `release/X.Y.Z` в `main` → push в `main`
  → `rust-release.yml` (после bootstrap) публикует `stable/` + `root/`, ставит тег
  `vX.Y.Z` и создаёт GitHub Release.

## Пины `AWG_ENGINE_SHA256`

`n2s-awg-engine` собирается из `rust/awg-engine` в том же job, но перед упаковкой
его SHA256 сверяется с `AWG_ENGINE_SHA256` в `scripts/build-compact-feed.py`
(защита от подмены бинаря). Бинарь встраивает пути `rust-src` при
`-Zbuild-std` и пути registry (`~/.cargo/registry`), поэтому
`scripts/build-rust-compact.sh` и job `awg-engine` передают
`--remap-path-prefix=<sysroot>=/rustc` и `--remap-path-prefix=<cargo_home>=/cargo`:
хэш не зависит от `RUSTUP_HOME`, `CARGO_HOME` и хоста раннера.

- `mipsel`: два допустимых хэша — zig cc (hosted CI, `compact.yml`) и
  muslsf-gcc (self-hosted runner, `rust-release.yml`).
- `aarch64`/`armv7`: профиль как у фид-сборок (`LTO=false`,
  `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`), стд. toolchain раннера.
- Любое изменение `rust/awg-engine` (или его зависимостей) в том же PR
  пересобирает движок и обновляет `AWG_ENGINE_SHA256`; гейт `check.sh --fast`
  проверяет это правилом гигиены C23. Job `compact.yml` `awg-engine` при каждом
  PR сверяет хэши всех трёх архитектур с пинами и падает с фактическим хэшем,
  если пин устарел — его и нужно вписать. Локальная пересборка:
  `sh scripts/build-rust-compact.sh mipsel mipsel-3.4_kn <версия>` (muslsf-gcc)
  и та же команда в CI-job `mips`/`awg-engine` (zig cc).

## Flow канала: dev → stable

- `dev` — каждый push в `n2s` автоматически публикует dev-фид (свежие изменения, без
  ручного hardware-гейта, может быть нестабильно). Канал выбирается в Настройки → Система
  (`update_channel` в `POST /api/system/settings`).
- `stable` — только после полного гейта:
  1. `scripts/agent/check.sh` зелёный (свежий PASS-отчёт);
  2. свежий PASS-отчёт router-тестсьюта с реального Keenetic (`scripts/panel-smoke.sh` с `N2S_REPORT`).
  3. `scripts/agent/release.py release --router-report <файл>` → PR `release/X.Y.Z` в `main`
     → CI публикует stable-фид, тег `vX.Y.Z` и GitHub Release.

### Команда прогона смоука и отчёт

```sh
N2S_PASSWORD=… N2S_REPORT=/tmp/router-report.txt sh scripts/panel-smoke.sh [LAN_IP]
```

- Если `N2S_REPORT` задан, в конце пишется key=value-отчёт атомарно (temp+mv):
  ```
  format=n2s-router-smoke/v1
  version=<версия панели>
  channel=<update_channel>
  finished_at=<epoch seconds>
  result=PASS|FAIL
  failed=<число ошибок>
  ```
- В отчёт не попадают секреты.
- Срок свежести отчёта для релиза — 7 дней. При `result=PASS` и `failed=0` отчёт валиден.
- Если `N2S_REPORT` не задан — поведение как раньше (PASS/FAIL на stdout, код выхода как раньше).
- Проверки не меняют постоянные настройки и канал; backup — только read-only snapshot
  (`POST /api/system/backup`, бинарный ответ). Существующие reload/bypass apply остаются.

Старые EA-релизы (`2.0.0-ea-*+rustNN`) остаются историей; новый stable-релиз
становится Latest.

## Dependabot

Все экосистемы нацелены на `n2s` (`target-branch: "n2s"`); gomod убран — legacy-Go
только читается. Внеплановые обновления попадают в релизный план через `CHANGELOG`
при релизе.
