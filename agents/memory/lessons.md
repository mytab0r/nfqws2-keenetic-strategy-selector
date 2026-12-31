# Журнал уроков (append-only)

Урок — это наблюдение, превращённое в правило и подкреплённое проверкой.
Формат: `## L-NNN`, затем `**Область:**`, `**Наблюдение:**`, `**Правило:**`, `**Проверка:**`.
Аудит `lessons.incomplete.*` ругается на записи без «Правило»/«Проверка».

## L-001 Проверять ровно ту сборку, что собирает продукт
- **Область:** rust,ci,gate
- **Наблюдение:** 2026-12-11 три агента отчитались «зелёно», проверив одну цель
  без фич: дважды это стоило сломанной сборки, один раз — поломки тестов.
- **Правило:** перед коммитом гонять `cargo clippy --locked --all-targets -- -D warnings`
  и `cargo check --locked --no-default-features --features nfqws2-strategy/compact -p nfqws2-strategy`.
  «Мой крейт собрался» — не аргумент.
- **Проверка:** `scripts/agent/check.sh` (C8, C9) и `.github/workflows/ci.yml`.

## L-002 Один лишний флаг в данных блокирует все туннели
- **Область:** awg,awg-rules,routing
- **Наблюдение:** 2026-12-20 на KN-1010 у профиля вне `rust_static_routing.targets`
  стоял `config.routing.active=true`; `standalone_ex` проверяет все серверы,
  и запуск **всех** туннелей падал с «требуется управление политиками маршрутизации».
- **Правило:** гейт по данным должен нормализовать документ, а не отказывать
  операции; проверки инварианта — на согласованность receipt↔`awg.json`.
  Правка данных на роутере — только с бэкапом `.bak-<ts>`.
- **Проверка:** регрессионный тест `stale_legacy_active_flag…` + (план)
  `awg.receipt.stray_active` в `openspec/changes/rust-awg-selfheal/`.

## L-003 Секреты в публичном гит — инцидент, а не правка
- **Область:** security,git
- **Наблюдение:** 2026-12-20 в публичный репозиторий были закоммичены `awg*.json`
  с приватными ключами (коммит `df39247`, ветка `n2s`).
- **Правило:** удаление файла из индекса не отзывает ключи. Сначала ротация
  ключей владельцем, потом `git filter-repo`. Агент сам ротацию и перезапись
  истории не делает — только сообщает.
- **Проверка:** контракт C1/C16 (`scripts/agent/hygiene.py`) + `.githooks/pre-commit`
  + `docs/runbook-secrets.md`.

## L-004 Pre-commit должен блокировать, а не предупреждать
- **Область:** agent-guard
- **Наблюдение:** 2026-12-20 первая версия `hygiene.py --files` выводила секреты
  предупреждением, и pre-commit пропустил бы коммит с приватным ключом.
- **Правило:** проверка перед коммитом возвращает ненулевой код; «warn» допустим
  только для того, что уже существует в репозитории и чинится отдельно.
- **Проверка:** тест `python3 scripts/agent/hygiene.py --files <файл с ключом>`
  обязан дать `rc=1`.

## L-022 Детект статуса модуля: не полагаться на глобальный PATH в тестах

- **Область:** rust/panel/src/modules, тесты
- **Наблюдение:** 2026-12-31 тест детекта модуля `mihomo`, использующий `std::env::set_var("PATH", ...)`, нестабилен под параллельным прогоном тестов: PATH процесса глобален, тесты бегут в одном процессе, и чужой тест может перезаписать PATH между вызовами `find_binary`. Также hand-made x86_64 ELF не гарантированно выполняется ядром хоста.
- **Правило:** в тестах детекта модуля передавать путь через `Module.paths` (с `Box::leak` для `'static`), а не подменять глобальный PATH; не эмулировать выполнение бинарника через самосборный ELF — достаточно проверить `check_elf` + парсинг вывода версии отдельно.
- **Проверка:** `cargo test --locked -p nfqws2-strategy modules::` — 13 тестов зелёны, без предупреждений компиляции (`-D warnings`).

- **Область:** rust, ci, cross-compile, feed
- **Наблюдение:** `n2s-awg-engine` требует кросс-компиляции под aarch64/armv7/mipsel
  с фиксированным SHA256 + ELF-проверкой. Тест `preflight_engine_present_reports_rust_userspace`
  (`rust/awg-profile/tests/preflight_engine_present.rs`) проверяет: наличие бинарника
  в ресурсах сборки → `engine == "rust-userspace"`; отсутствие → `engine == "none"`,
  `Runner` не вызывается. Внедрение `--awg-engine` в `build-compact-feed.py` и
  `build-rust-compact.sh` требует внимания к совпадению SHA256 по архитектуре и
  прохождению `rust_release_elf.py`. CI-шаг в `.github/workflows/compact.yml` собирает
  тарболы и sha256, но требует подключения mipsel-softfloat-линкера (`scripts/rust-mips-cc.py`).
- **Правило:** `--awg-engine` binary в фиде должен иметь фиксированный SHA256 по
  нормализованной архитектуре (aarch64/armv7/mipsel), проверяться `check_elf` +
  `rust_release_elf.py`, иначе фид-сборка завершается ошибкой. Порядок инсталации:
  сначала панель, затем AWG-движок и модули. SHA256 pins хранятся в `scripts/build-compact-feed.py`
  и обновляются в том же PR, где меняется `rust/awg-engine` (гейт C23, см. L-047).

## L-022 Аддитивное поле профиля не ломает старые документы (пункт 3.1.1 change `rust-awg-selfheal`)
- **Область:** awg-profile
- **Наблюдение:** 2026-12: поле `firmware_link` добавлено аддитивно, старые документы без поля валидны.
- **Правило:** аддитивные поля профиля не ломают старые документы; при наличии поля валидируется форма, секресы не хранятся.
- **Проверка:** `firmware::firmware_link_tests` + `validate_profile`.

## L-023 Kernel-профиль проверяется перед выбором KernelModule (пункт 3.2.1 change `rust-awg-engine`)
- **Область:** awg-profile
- **Наблюдение:** `select_engine_ordered` при `kernel=true` сразу отдаёт `KernelModule` без проверки, что ядро принимает профиль — при неподдерживаемом профиле панель выбрала бы ядерный путь и сломала бы туннель.
- **Правило:** выбор `KernelModule` только после `kernel::profile_supported` (`awg setconf` rc=0); отказ профиля → `RustUserspace` (есть артефакт) или `None` с причиной (без артефакта).
- **Проверка:** `runtime::tests::{kernel_module_when_awg_set_succeeds, kernel_unsupported_profile_falls_to_userspace, kernel_unsupported_profile_without_artifact_reports_none}` (mock Runner, фикстура `awg set` rc=0/EINVAL).

- **Область:** awg-profile, firmware, change-запрос
- **Наблюдение:** поле `firmware_link = { iface, peer_pubkey, linked_at }` в `server.config`
  моделируется для 3.1.2 (идентичность/мерж прошивки). Как аддитивное, оно не должно
  блокировать загрузку старых `awg.json` без этого поля.
- **Правило:** валидатор аддитивного поля принимает его отсутствие (additive) и
  проверяет форму только при наличии (`iface` nwg*/awg*, `peer_pubkey` — Curve25519,
  `linked_at` — unix-время). Доступ к полю — через аксессоры `firmware_link` /
  `set_firmware_link` / `clear_firmware_link` в `rust/awg-profile/src/firmware.rs`,
  а не через прямое индексирование `doc["servers"][i]["config"]["firmware_link"]`.
- **Проверка:** тесты `firmware::firmware_link_tests` (+ старый тест
  `status_explains_default_iface_when_only_firmware_tunnels_exist` не ломается),
  `cargo clippy -p nfqws2-awg-profile --locked --all-targets -- -D warnings`,
  `scripts/agent/check.sh --fast`.
- **Проверка:** `scripts/agent/red_green.sh --task openspec-next-rust-awg-engine-2-5-1 --cmd 'cd rust && cargo test --locked -p nfqws2-awg-profile --test preflight_engine_present'` даёт `red_failed=true, green_passed=true`. Fast gate `check.sh --fast` зелёный. Файл `.github/workflows/compact.yml` содержит `awg-engine` job. Контракт C9 (`scripts/agent/check.sh`).

## L-005 Задача без предзаполненного контекста = ресёрч и импровизация
- **Область:** agents,pipeline
- **Наблюдение:** задачи, сформулированные как «разберись, почему падает»,
  заставляли агента ходить по дереву, читать чужие подсистемы и придумывать
  требования; результат не совпадал с намерением.
- **Правило:** пакет задачи (`agents/tasks/<slug>.md`) содержит файлы, строки,
  существующие тесты, команды гейта и уроки. Не хватает — эскалация, не поиск.
- **Проверка:** гейт этапа plan в `agents/pipeline.yml` + `scripts/agent/task_packet.py`.

## L-007 Секретные строки не попадают в логи через Debug/Display
- **Область:** rust,awg-engine,security
- **Наблюдение:** `UapiSet::private_key` и `preshared_key` были `String`, а `#[derive(Debug)]` на команде UAPI позволяет ключу попасть в отладочные логи и stderr.
- **Правило:** секретные значения хранятся в `SecretString` (`zeroize.rs`), `Debug`/`Display` выдают маску `***`, а `drop` затирает буфер нулями; значение раскрывается только через `expose_secret()` для передачи по протоколу.
- **Проверка:** `cargo test -p n2s-awg-engine --test zeroize` (ключ не в Debug-выводе, протокол whole) + `cargo clippy -p n2s-awg-engine --all-targets -- -D warnings`.

## L-008 Отсутствие артефакта Rust-движка — явная ошибка со ссылкой на сборку
- **Область:** rust,awg-profile,awg-engine
- **Наблюдение:** 2026-12-28 отсутствие бинарника `n2s-awg-engine` давало неинформативный `engine_unavailable_text` («нужен kmod-amneziawg или awgtun-cli»), а не отсылку к сборке под архитектуру; пользователь не мог понять, какую именно артефактную версию нужно собрать.
- **Правило:** когда userspace-движок выбран, но артефакта нет на диске, ошибка называет архитектуру и константу `ENGINE_BIN` (`n2s-awg-engine`) и предлагает собрать выпуск для этой архитектуры; Runner не вызывается (фальшивых команд нет).
- **Проверка:** unit-тест `missing_artifact_reports_build_for_architecture` с mock `Runner` + `cargo clippy -p nfqws2-awg-profile --all-targets -- -D warnings`.

## L-006 Автономный конвейер обязан иметь предел траты и dead-man switch
- **Область:** agents,pipeline,cost
- **Наблюдение:** 2026-12-20 первый запуск `claude -p` на тривиальный запрос стоил
  $0.14 (27k входных токенов системного промпта), а раннер не ограничивал ни
  стоимость, ни число шагов; при этом никто не заметил бы, если бы cron перестал
  тикать — панель просто перестала бы обновляться молча.
- **Правило:** лимиты моделей задаёт провайдер (9router/OpenCode Go: rolling/weekly/monthly),
  а не выдуманный локальный `$`-потолок; `N2S_DAILY_BUDGET`/`N2S_AGENT_BUDGET`
  по умолчанию выключены (`inf`/`0`), расход по-прежнему пишется в
  `agents/evidence/costs.jsonl`; у конвейера есть внешний dead-man switch
  (`agent-watchdog.yml`), который живёт в GitHub, а не на том же хосте, что раннер.
- **Проверка:** `scripts/agent/runner.py` (функции `spend_today`, `claude_cmd`),
  `.github/workflows/agent-watchdog.yml`, отчёт `agents/evidence/costs.jsonl`.

## L-007 Ветка без PR — это не «уже сделано», а застрявшая задача
- **Область:** agents,pipeline
- **Наблюдение:** 2026-12-20 `runner.py` падал с «ветка уже существует», если
  прошлый запуск упал после `git switch -c`. Задача навсегда оставалась в
  очереди, и каждый тик cron молча спотыкался об неё.
- **Правило:** существование ветки проверять вместе с наличием PR: есть PR —
  ждать ревью; нет PR — ветку удалить (локально и в origin) и пересоздать.
- **Проверка:** блок «застрявшие ветки» в `scripts/agent/runner.py:cmd_run`.

## L-008 Worktree слота обязан подцеплять зависимости и переиспользовать путь
- **Область:** agents,pipeline,worktree
- **Наблюдение:** 2026-12-20 в свежем `git worktree` полный гейт упал сразу:
  `first run npm --prefix frontend run build:compact: No such file or directory`
  (нет `frontend/node_modules`), а cargo собирал все крейты с нуля, потому что
  путь дерева менялся от задачи к задаче (`worktrees/issue-17`).
- **Правило:** worktree слота имеет постоянный путь `worktrees/slot-N` и
  переиспользуется (`reset --hard origin/n2s` + `clean -fd`), а
  `frontend/node_modules` подцепляется симлинком из главного дерева.
- **Проверка:** `python3 scripts/agent/runner.py run --worktree` печатает
  `worktree: /mnt/data/n2s-lab/worktrees/slot-N`, в дереве виден симлинк
  `frontend/node_modules`, `scripts/agent/check.sh` в worktree зелёный.

## L-009 Конвейер тестировать фейковым агентом, а не настоящим
- **Область:** agents,testing
- **Наблюдение:** 2026-12-20 живой прогон `runner.py run --issue 17` съел
  ~10 минут и реальные деньги, был убит таймаутом инструмента на середине:
  ветка и worktree остались, доказательства и стоимость не записались.
- **Правило:** прогонять конвейер через `N2S_CLAUDE_BIN=<фейк>` + короткий
  тест-скрипт; живого агента звать только когда механика уже проверена.
- **Проверка:** `N2S_CLAUDE_BIN=/tmp/fakebin/fakeclaude` и `N2S_SKIP_FULL_GATE=1`
  проходят ветку, коммит и запись исхода без расхода токенов.
## L-010 `Closes #N` не закрывает issue, если PR целится не в default-ветку
- **Область:** agents,github,pipeline
- **Наблюдение:** 2026-12-20 PR #19 (`Closes #17`) смержился в `n2s`, но issue
  #17 осталась OPEN: default-ветка репозитория — `main`, а GitHub закрывает
  issue по ключевому слову только при мерже в default-ветку.
- **Правило:** после мержа issue закрывает сам конвейер: шаг `close-merged`
  в `scripts/agent/autonomy.py` (раз в тик, по смерженным PR в `n2s`).
  Ручная проверка после PR: `gh issue view N --json state`.
- **Проверка:** `python3 scripts/agent/autonomy.py close-merged` печатает
  `PR #… смержен (sha) -> закрываю issue #N`, issue переходит в `CLOSED`.

## L-011 Красные job'ы `mips`/`openwrt` и флейк `test` — не про диффы задач
- **Область:** agents,ci
- **Наблюдение:** 2026-12-20 на PR только с `design.md` упали job'ы `mips`/`openwrt`
  (`CHANGELOG.md: нет раздела «## [0.1.0-rust.6]» — запишите изменения перед сборкой`,
  то есть проблема ветки, а не PR) и `test` — флейк
  `routing_http_off_noop_legacy_refusal_and_idle_shutdown`
  (`assertion failed: {"error":"iptables exit status: 4"}`) при 430 зелёных.
- **Правило:** актуальный набор required — `rust frontend contracts test`
  (см. L-022); красные необязательные `mips`/`openwrt` не блокируют мерж — их
  починку не гнать в PR задачи.
- **Проверка:** `gh pr checks N` — `rust`/`frontend` success → PR мержится
  (`gh pr view N --json state` → `MERGED`).

## L-012 Дедуп находок — по всем состояниям и по fingerprint, fail-closed
- **Область:** agents,queue
- **Наблюдение:** `queue_issue.py` искал только OPEN issue с меткой `agent:queue`.
  Закрытая или перемаркированная находка (`openspec.stale.rust-awg-openwrt`, #18)
  воскресала новым issue на каждом прогоне аудита.
- **Правило:** искать `finding: <id>` и `<!-- n2s-fingerprint: sha256 -->` среди
  `--state all`; открытый issue с целевой меткой — комментарий, закрытый/чужой —
  пропуск (новый issue не создаётся). Ошибка `gh` — `SystemExit`, а не «думаем,
  что дублей нет».
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_pipeline.py -k QueueIssue`;
  живой `python3 scripts/agent/queue_issue.py --dry-run --include-warn` →
  `comment #18 ... создано 0`.

## L-013 Ретраи, backoff и dead-letter — единый FSM для `slot-run.sh`
- **Область:** agents,slot-run
- **Наблюдение:** счётчик попыток рос только при rc=3; rc=1 сразу эскалировал,
  rc=0/2 его не сбрасывали; между тиками счётчик не жил.
- **Правило:** состояние попыток в `$STATE/attempts/<issue>` (+ `.next` epoch);
  rc=1/3 инкремент и backoff `base<<(n-1)` (cap 60 мин, `N2S_ATTEMPTS_CAP=3`,
  `N2S_RETRY_BASE_MIN=5`), на кап — метка `escalation`; rc=0/2 снимают
  `agent:queue`+`agent:wip`, ставят `agent:waiting-review`, сбрасывают попытки;
  rc=4 (бюджет) — освободить wip без инкремента.
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_pipeline.py -k SlotRun`.

## L-014 Любой сбой раннера → E-*.md + комментарий, аудит/статус видят bold STATUS
- **Область:** agents,runner,audit
- **Наблюдение:** ранние выходы (`timeout`, `fast_gate_red`, `no_changes`,
  `pr_create_failed`) не писали эскалацию; `audit.py`/`status.py` искали
  `STATUS: OPEN`, а шаблон писал `- **STATUS:** OPEN` — эскалации были невидимы.
- **Правило:** все отказы идут через `fail_task()` (коммит ветки при нужде,
  `agents/escalations/E-<slug>.md` со `STATUS: OPEN`, comment в issue,
  `record_outcome`, rc=1); regex `STATUS:\**\s*OPEN\b` — один для audit и status.
- **Проверка:** тесты `test_audit_detects_generated_escalation`, `test_fail_task_writes_escalation`.

## L-015 Приоритет очереди и защита от голодания; wip ставится до запуска
- **Область:** agents,queue
- **Наблюдение:** `candidates()` сортировал по номеру: warn мог вытеснить blocker,
  старый issue — голодать; метка `agent:wip` ставилась после `Popen` — гонка двух тиков.
- **Правило:** score = `severity (blocker 50, warn 10) + 2*min(age_h, 96)`
  (`N2S_STARVATION_H`), tie — номер (FIFO); исключать `agent:wip`,
  `agent:waiting-review`, `escalation` и issue с `.next > now`; `spawn()` ставит
  `agent:wip` до старта и откатывает метку+слот при `OSError`.
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_pipeline.py -k Autonomy`.

## L-016 Владелец находки определяет метку: только implementer/verifier/integrator в очередь
- **Область:** agents,queue,watchdog
- **Наблюдение:** находки с owner=human/planner и служебные issue watchdog/salvage
  попадали в `agent:queue` — агенты их не решали, очередь засорялась.
- **Правило:** `AGENT_OWNERS` → `agent:queue`, остальное → `escalation` + метка
  владельца; закрытый немерженный PR возвращает issue в `agent:queue` с
  `agent:retry-N` (workflow `agent-pr-closed.yml`) и на капе `N2S_ATTEMPTS_CAP`
  переводит в `escalation`.
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_pipeline.py -k "owner or pr_closed"`.

## L-017 Workflow hardening: SHA-pin, least privilege, concurrency, fail-closed
- **Область:** agents,ci
- **Наблюдение:** `uses:` по тегам, `permissions` шире нужного, нет `concurrency`
  и `timeout-minutes`, audit-workflow мог «пройти» без свежего отчёта.
- **Правило:** `actions/*` — полный 40-символьный SHA с `# vN`; `permissions`
  минимальные (automerge — `{}` + `AUTOMERGE_TOKEN`); `concurrency` на workflow/PR;
  `timeout-minutes`; audit проверяет mtime отчёта и допускает только rc 0/1;
  gh-API ретраи с backoff; роли `planner/reviewer/chronicler` явно `manual`
  в `agents/pipeline.yml` (гейт мержа — обязательные CI-проверки, C18).
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_pipeline.py -k Workflow`;
  `python3 -c "import yaml,glob; [yaml.safe_load(open(f)) for f in glob.glob('.github/workflows/*.yml')]"`.

## L-018 Контракт непрерывности: не «спроси/остановись», а сам выясни и продолжай
- **Область:** agents,pipeline,docs
- **Наблюдение:** контракт и роли предписывали «не уверен — не делай шаг», «что
  НЕ проверено», `manual`-роли и эскалацию-blocker; агент останавливался, а пул
  простаивал.
- **Правило:** не уверен — выясни сам (код/тесты/логи/API/документы/сеть), проверь
  дешёвую гипотезу, действуй, зафиксируй ADR; отчёт — «что проверено и какими
  командами»; эскалация (`E-*.md`+issue) не блокирует конвейер (severity warn) и
  не останавливает остальную работу; запускай сабагентов, основная сессия
  оркестрирует до доказанного тестами результата; planner/reviewer/chronicler —
  автоматические (`task_packet.py`, `review.py`, `learn.py`).
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_pipeline.py -k "automatic or escalation_is_not_blocker"`.

## L-019 Автоматический review-гейт и возврат зависшего `agent:wip`
- **Область:** agents,runner,autonomy
- **Наблюдение:** между verify и PR не было автоматического reviewer, а задача с
  `agent:wip` после смерти слота/раннера навсегда исключалась из `candidates()`.
- **Правило:** `scripts/agent/review.py` проверяет self-review (`SELF_REVIEW:`),
  scope/allowed_paths, запретные пути, evidence red→green и `check.sh --fast`;
  запускается в `runner.py` и в `agent-guard.yml` для `task/*`. `autonomy.py
  reclaim_stale_wip` возвращает зависший `agent:wip` старше `N2S_WIP_STALE_MIN`
  в очередь с attempts/backoff, на cap — `escalation`. Любой отказ = повторная
  попытка, после 3 — эскалация, но другие задачи продолжают идти.
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_pipeline.py -k "review_gate or stale_wip or SlotRun"`.

## L-020 Panel-тест не должен зависеть от хостового iptables
- **Область:** rust,panel,ci,agents
- **Наблюдение:** `routing_http_off_noop_legacy_refusal_and_idle_shutdown` на CI
  падал с `iptables exit status: 4`, потому что `dnsserver::redirect` вызывал
  хостовой `iptables` даже при пустых мостах.
- **Правило:** внешние команды в тестах изолировать швом-`Runner` внутри сервиса
  (`Service::new_with_runner`), прод оставляет `System`; в тестовом
  `AppState::open` — no-op runner. `test` включён в обязательные проверки
  автомержа на `n2s` (`rust frontend contracts test`) после стабилизации job
  (ADR 0004, L-022).
- **Проверка:** `cd rust && cargo test --locked -p nfqws2-strategy routing_http_off_noop_legacy_refusal_and_idle_shutdown`;
  `python3 -m unittest scripts/agent/tests/test_pipeline.py`.

## L-021 Обязательный CI-job проверяется целиком; legacy-Go и версия фида — его зависимости
- **Область:** ci,workflow,compact
- **Наблюдение:** job `test` в `compact.yml` годами падал на первом шаге (panel-тест),
  из-за чего никто не видел следующие отказы: захардкоженный `N2S_FEED_VERSION:
  0.1.0-rust.6` не имел раздела в `CHANGELOG.md` (`build-rust-compact.sh` падал),
  а legacy-Go `internal/app/automation.go:378` содержит `sdfunc` и не компилируется
  на шагах `build-compact.sh`/`go test` (править запрещено AGENTS §5).
- **Правило:** прежде чем делать job обязательным, прогнать его до конца и проверить
  все зависимости; версию сборки выводить из `CHANGELOG.md` (`sed` по последнему
  `## [<digit>...]`), а не дублировать литералом. Legacy-Go шаги в `test` убраны
  (read-only/некомпилируемы, AGENTS §5), host-бинари для тестов собираются без
  LTO; job `test` включён в required (ADR 0004, L-022).
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_pipeline.py`;
  `python3 -c "import yaml; yaml.safe_load(open('.github/workflows/compact.yml'))"`.

## L-022 `test` — обязательный гейт: legacy-Go вне job, тестовые бинари без LTO
- **Область:** ci,workflow,compact,agents
- **Наблюдение:** `test` оставался необязательным из-за legacy-Go `sdfunc`, а
  `cargo build --workspace --release` с LTO/codegen-units=1 терял hosted runner
  (exit 143 / lost communication).
- **Правило:** в `compact.yml` job `test` (сейчас aggregator `test-host`/`test-arm64`/`test-armv7`/`test-standalone`) не вызывает legacy-Go (`setup-go`,
  `scripts/build-compact.sh`, `go test`), собирает только нужные host-бинари
  (`nfqws2-strategy`, `nfqws2-runs`, `nfqws2-strategies`, `nfqws2-tgws`,
  `nfqws2-geo`) с `CARGO_PROFILE_RELEASE_LTO=false` и
  `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16` (плюс `CARGO_BUILD_JOBS=2` и
  `CARGO_INCREMENTAL=0` в шаге 4 против OOM/потери hosted runner); тестовые cross-сборки ARM64/armv7
  в ARM-job-ах тоже без LTO (иначе шаг >1ч), продуктовые релизные сборки сохраняют
  release-профиль. `automerge.yml` требует `rust frontend contracts test`,
  окно ожидания проверок — 2ч (`deadline + 7200`, `timeout-minutes: 180`).
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_pipeline.py`;
  CI job `test` зелёный на PR ветки `task/test-required-gate`.

## L-023 CHANGELOG хранит `## [Unreleased]`, тесты changelog не зависят от числа релизов
- **Область:** rust,panel,changelog
- **Наблюдение:** после добавления `rust50` из `CHANGELOG.md` пропал заголовок
  `## [Unreleased]`, и job `test` впервые дошёл до panel-тестов: упали
  `test_parse_changelog_structure` и `merged_entries_cover_the_build_the_network_lags_behind`
  (последний ещё и зависел от того, что `rust20` влезает в лимит 30 записей).
- **Правило:** верхним разделом `CHANGELOG.md` держать `## [Unreleased]`; тесты
  `changelog.rs` брать версии из фактического топа `parse_changelog`, а не
  хардкодить давние релизы. Полный локальный гейт panel-тесты не запускает —
  после правок в `rust/panel` гонять `cargo test -p nfqws2-strategy`.
- **Проверка:** `cargo test -p nfqws2-strategy --locked --offline` (431 passed).

## L-024 Интеграционные скрипты после миграции Go→Rust сверять с Rust-семантикой
- **Область:** ci,scripts,panel,tgws,runs
- **Наблюдение:** job `test` впервые дошёл до `scripts/test-rust-tgws.py` и
  `scripts/test-rust-runs.py` и упал: скрипты ждали старое Go-поведение
  (`bad` инкрементится на закрытом сокете без заголовка; `capabilities.modes ==
  ["current_https"]`), а Rust-панель считает `bad` только для полного
  невалидного MTProto-заголовка и добавляет режим `strategy_matrix`.
- **Правило:** при включении job в обязательный гейт прогонять все его
  интеграционные скрипты локально против release-бинарей; ожидания скриптов
  сверять с Rust-юнит-тестами и кодом, а не с историческим Go-поведением.
  В `test-rust-tgws.py` полный невалидный заголовок собирается через
  `openssl enc -aes-256-ctr` (SHA-256 ключ как в `rust/tgws/src/crypto.rs`).
- **Проверка:** `python3 scripts/test-rust-tgws.py <release>/nfqws2-strategy`;
  `python3 scripts/test-rust-runs.py --panel <release>/nfqws2-strategy`;
  `python3 scripts/test-rust-panel.py --panel <compact-release>/nfqws2-strategy --runs <release>/nfqws2-runs`;
  `python3 scripts/test-rust-runs.py --panel <compact-release>/nfqws2-strategy --worker <release>/nfqws2-runs`.


## L-025 Интеграционный запуск прогона ждёт освобождения active-slot
- **Область:** ci,scripts,runs,panel
- **Наблюдение:** `scripts/test-rust-runs.py` в CI получил 400 `a run is already
  in progress` на старте нового прогона сразу после `cancelled`: worker пишет
  терминальный отчёт в store до выхода процесса, а панель освобождает
  `active`-slot и `Permit` после `child.wait()`.
- **Правило:** в интеграционном скрипте `launch()` повторяет POST `/api/runs`
  при 400 `a run is already in progress` через `wait_for`, не принимая этот
  короткий race за ошибку запуска.
- **Проверка:** `python3 scripts/test-rust-runs.py --panel <release>/nfqws2-strategy`
  и с `--worker <release>/nfqws2-runs`.


## L-026 Path-aware CI фильтрует шаги, а не обязательные job-имена
- **Область:** ci,workflow,compact,automerge
- **Наблюдение:** `compact.yml`/`ci.yml` запускались на любой PR и гоняли
  Rust workspace, frontend и ARM cross-сборки даже для правок docs/agents или
  только frontend; час ожидания на каждую правку. При этом автомерж `n2s`
  fail-closed ждёт check-run'ы `rust`, `frontend`, `contracts`, `test`:
  `paths`-фильтр в `on.pull_request` убрал бы job целиком и повесил merge.
- **Правило:** обязательные job-имена оставлять всегда запускаемыми, а тяжёлые
  шаги включать по выходам `scripts/ci-scope.py` (`id: scope`). Неизвестные
  пути, `.github/workflows/**`, сам классификатор, пустой/нулевой base и ошибка
  git дают `full=true` (fail-closed). Тяжёлый `test` делить на параллельные
  `test-host`/`mips` (только mipsel) с aggregator-job `test` (`needs`, `if: always()`), а ARM64/armv7/standalone и OpenWrt — только на теге `v*`/workflow_dispatch; каждый job сам ставит свои toolchain/зависимости: `clang llvm qemu-user`, `cargo fetch --locked` перед `cargo metadata --offline`,
  падает при любом результате кроме `success`), сохраняя имя required check.
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_pipeline.py`
  (класс `PathAwareCITest` красный на базе без scope-условий, зелёный с ними);
  `scripts/agent/check.sh --fast`.

## L-027 Ожидание stderr панели в фикстуре обязано иметь дедлайн
- **Область:** ci,scripts,panel
- **Наблюдение:** `scripts/test-rust-panel.py` читал `process.stderr` в
  бесконечном цикле `for line in ...`; в CI панель осталась жива, но строка
  `listening on` не пришла, и шаг host-интеграции висел 30+ минут до ручной
  отмены без диагностики.
- **Правило:** фикстура запуска панели читает stderr через `select` с
  дедлайном (20 с), копит вывод и при таймауте/выходе процесса бросает
  `RuntimeError` с хвостом stderr; `finally` делает `terminate`, затем `kill`
  после таймаута. Ожидание рестарта панели в тесте — не короче graceful
  shutdown (iptables/nfqueue чистка до 8 с), с повтором на таймаут запроса.
  Шаги интеграции в workflow ограничены `timeout`.
- **Проверка:** `python3 -m py_compile scripts/test-rust-panel.py`;
  `scripts/agent/check.sh --fast`; прогон `test-host` в CI.

## L-028 Тяжёлую/Windows-работу не тащить на proxmox — проверять G1zm0
- **Область:** agents,autonomy,capacity,docs
- **Наблюдение:** агенты на proxmox забирали все слоты и локальные сборки,
  хотя рядом есть linked-окружение G1zm0 (Windows PC) для Windows-задач,
  тяжёлых сборок и читающих прогонов; при перегрузке задачи стояли в очереди
  или конкурировали за CPU вместо делегирования.
- **Правило:** перед тяжёлой работой проверять `scripts/agent/capacity.py`
  (`decide`): при `load1 > 8`, `ALERT` в `/var/log/orphan-reaper.log` или
  занятых `N2S_SLOTS` нелокальная задача идёт в очередь G1zm0
  (`<N2S_STATE>/g1zm0-queue.jsonl`), а не в локальный слот; Windows-задачи —
  всегда G1zm0. Правки `/mnt/data/n2s-lab/src`, секреты и денежные/доступные
  решения не делегируются. URL: `https://t3-pc.pxbt.app`, при сбое LAN-фолбэк
  `http://192.168.1.144:3773` с тем же `environmentId`.
- **Проверка:** `python3 -m unittest scripts.agent.tests.test_capacity_g1zm0`;
  `scripts/agent/check.sh --fast`.

## L-029 Машинозависимые адреса — в env, не в код (C21)
- **Область:** agents,capacity,docs
- **Наблюдение:** адреса G1zm0 (LAN-IP, uuid окружения, `t3-pc.pxbt.app`) и путь
  хоста были зашиты в `scripts/agent/capacity.py` — репозиторий знал про
  конкретную машину владельца, перенос на другой хост ломал делегирование молча.
- **Правило:** локальные IP, uuid окружения, личные домены и пути хоста читать
  из окружения (`/opt/hermes-ops/agent.env`, экспортируется раннером); в коде
  только `os.environ.get(...)` с fail-closed поведением при пустом значении.
  Осознанное исключение помечать комментарием `machine-scan: allow`.
- **Проверка:** `python3 -m unittest scripts.agent.tests.test_hygiene_machine`;
  `BASE=origin/n2s python3 scripts/agent/hygiene.py --base origin/n2s` (C21).

## L-030 Последний блок ответа обязан содержать `TEST_CMD: <одна команда, котор
- **Область:** agents,implementer
- **Наблюдение:** Агент 3 раз закончил задачу без строки `TEST_CMD:` — доказательство red→green собрать нельзя, PR не открывается, задача уходит в эскалацию. (по `agents/../outcomes.jsonl`, класс `no_test_cmd`)
- **Правило:** Последний блок ответа обязан содержать `TEST_CMD: <одна команда, которая падает до фикса и проходит после>`. Без неё задача считается недоказанной.
- **Проверка:** `jq -r 'select(.reason=="no_test_cmd")' agents/…/outcomes.jsonl | wc -l` и `grep -c TEST_CMD agents/evidence/*.agent-log.json`.
- **Источник:** авто-урок `scripts/agent/learn.py`, порог 3 повторов.

## L-031 Перед сдачей задачи гонять `scripts/agent/check
- **Область:** agents,implementer
- **Наблюдение:** Быстрый гейт `check.sh --fast` был красным 5 раз: агент сдал правку, не прогнав гигиену/синтаксис/контракты — ветка ушла в эскалацию. (по `agents/../outcomes.jsonl`, класс `fast_gate_red`)
- **Правило:** Перед сдачей задачи гонять `scripts/agent/check.sh --fast` и не отдавать результат, пока он красный: правка без зелёного гейта не считается сделанной.
- **Проверка:** `scripts/agent/check.sh --fast` возвращает 0 на HEAD задачи.
- **Источник:** авто-урок `scripts/agent/learn.py`, порог 3 повторов.

## L-031 Если изменение не требуется — писать это в ответе и закрывать задачу б
- **Область:** agents,implementer,planner
- **Наблюдение:** Агент 4 раз закончил задачу без единой изменённой строки: либо требование уже выполнено, либо пакет задачи не говорит, что менять. (по `agents/../outcomes.jsonl`, класс `no_changes`)
- **Правило:** Если изменение не требуется — писать это в ответе и закрывать задачу без PR; если пакет непонятен — эскалация `E-<slug>.md` с вопросом, а не пустой прогон за полный бюджет.
- **Проверка:** `git diff --stat` не пуст ЛИБО в `agents/escalations/E-<slug>.md` есть `STATUS: OPEN` с конкретным вопросом.
- **Источник:** авто-урок `scripts/agent/learn.py`, порог 3 повторов.

## L-031 Тяжёлую сборку и длинные прогоны (cargo test/clippy, полный гейт) не т
- **Область:** agents,pipeline,capacity
- **Наблюдение:** Агент 3 раз превысил таймаут: полный прогон claude не уложился в лимит, стоимость списана, результат потерян. (по `agents/../outcomes.jsonl`, класс `timeout`)
- **Правило:** Тяжёлую сборку и длинные прогоны (cargo test/clippy, полный гейт) не тащить в один заход с реализацией: сначала узкий тест, потом полный гейт — и проверять `scripts/agent/capacity.py` перед тяжёлой работой (L-028).
- **Проверка:** `agents/evidence/<slug>.agent-log.json` есть и `agents/evidence/<slug>.json` с `red_failed=true, green_passed=true`; срок выполнения < таймаута слота.
- **Источник:** авто-урок `scripts/agent/learn.py`, порог 3 повторов.

## L-032 Диск и git чистит код, а не разовая уборка
- **Область:** agents,autonomy,ci,docs
- **Наблюдение:** к 2026-12-24 на `/mnt/data` накопилось ~430 ГБ: 124 ГБ cargo-кэшей
  в трёх разных `CARGO_TARGET_DIR` (`check.sh`, `rust-release.yml`, `src/target`), 9.8 ГБ
  worktree в `src/.claude/worktrees`, 17 worktree и 139 веток — ни у одного объекта не
  было владельца/TTL; `prune_worktrees` смотрел только в `worktrees/slot-N`, ветки не
  удалялись нигде.
- **Правило:** у каждого создаваемого артефакта — владелец и TTL в `autonomy.py`:
  `prune_worktrees` по всем корням (`.claude/worktrees`, `t3/worktrees`, `worktrees`),
  `prune_branches` в `close_merged` (влитые удаляются, устаревшие — `archive/<branch>`
  + удаление, открытые PR и `gh`-недоступность fail-closed), `prune_caches` (один
  `CARGO_TARGET_DIR=/mnt/data/caches/n2s-target` на хост, лимит → `cargo clean`, TTL tmp),
  `check.sh` — guard свободного места и `TMPDIR` на `/mnt/data`; `tmp/flash_rec` не трогать.
  Подробности — `docs/storage-hygiene.md`.
- **Проверка:** `python3 -m unittest scripts/agent/tests/test_storage_hygiene.py`;
  `python3 scripts/agent/autonomy.py prune --dry-run`; `scripts/agent/check.sh --fast`.

## L-033 Cloudflare Worker без секретов у клиента: fail-closed и хеш-лимиты
- **Область:** agents,bug-reporting,security
- **Наблюдение:** приём клиентских багов через Worker требует, чтобы PAT жил только
  в secret binding, а KV/ответы/issue не содержали сырых IP и пользовательских
  доменов; иначе отчёт становится каналом утечки.
- **Правило:** Worker валидирует allowlist полей и consent до любых вызовов, при
  отсутствии `GITHUB_TOKEN`/`RATE_KV` или ошибке списка issue отвечает 503/502 и
  не создаёт issue (fail-closed); лимит считает по `sha256(salt\nIP\nокно)` в KV с TTL.
- **Проверка:** `python3 scripts/agent/tests/test_bug_report_worker.py` (node-харнесс
  с фейковыми fetch/KV; проверяет allowlist, fingerprint, дедуп, лимиты, отсутствие
  PAT/сырого IP/доменов в ответах и запросах к GitHub).

## L-034 Сначала воспроизводящий тест, который падает на базе, и только потом ф
- **Область:** agents,verifier
- **Наблюдение:** `red_green.sh` 3 раз не подтвердил red→green: тест либо проходит без фикса (не воспроизводит проблему), либо не проходит с фиксом. (по `agents/../outcomes.jsonl`, класс `red_green_failed`)
- **Правило:** Сначала воспроизводящий тест, который падает на базе, и только потом фикс. Если тест зелёный без правки — это не тест на исправление.
- **Проверка:** `agents/evidence/<slug>.json`: поля `red_failed` и `green_passed` оба `true`.
- **Источник:** авто-урок `scripts/agent/learn.py`, порог 3 повторов.

## L-035 Кнопка повтора во вкладке должна блокироваться во время запроса
- **Область:** frontend,ui-checklist
- **Наблюдение:** кнопка «Повторить» во вкладке mihomo оставалась активной во время ручного обновления статуса: при повторном клике могло уйти несколько одновременных запросов, а управление не говорило, что происходит (нарушение ui-checklist «busy controls are disabled and say what is happening»).
- **Правило:** каждое управление, инициирующее асинхронный запрос, получает флаг busy: кнопка disabled и текст меняется на процесс («Повторяю…»), пока запрос не завершится; ошибка показывается отдельно, spinner не висит вечно.
- **Проверка:** тест `MihomoContent disables retry button while busy` в `frontend/src/features/mihomo/Index.test.tsx`; `npm test` (367 pass), `npm run build:compact` зелёные.

## L-036 `red_green.sh` нужен `--test <цель>`, а не фильтр имени теста
- **Область:** agents,implementer,verifier
- **Наблюдение:** `cargo test -p n2s-awg-engine uapi::...` на базе даёт rc=0 (фильтр без совпадений = «0 тестов», успех), поэтому красный не зафиксировался. Только `cargo test --test uapi` упадёт на базе с rc=101 (цель не найдена) и пройдёт с фиксом.
- **Правило:** для нового модуля/теста команду red_green строить как `cargo test --test <имя_файла_в_tests/>`, а не фильтром по имени теста.
- **Проверка:** `agents/evidence/openspec-next-rust-awg-engine-2-1-2.json`: `red_rc=101`, `green_rc=0`, `red_failed=true`, `green_passed=true`. (feat(awg-engine): UAPI-протокол и TUN-устройство (2.1.2))

## L-037 Внешний бинарник в фид пакуется как awgtun: pin SHA256 + ELF + закрепление зависимости в базе
- **Область:** scripts,packaging,openwrt-feed
- **Наблюдение:** Mihomo — внешний процесс-чёрный ящик (не собирается cargo). Поддержка `--mihomo` отсутствовала в `scripts/build-compact-feed.py`/`build-rust-compact.sh`, хотя `mihomo-rust` 5.1.1 требует пакет mipsel/arm64 для OpenWrt. По образцу `nfqws2-strategy-awgtun` (`--awgtun`) добавлен `--mihomo`: SHA256-пин по архи (awgtun_arch), `check_elf` (статический ELF), пакет `nfqws2-strategy-mihomo` в `opt/usr/bin/mihomo`, и зависимость `nfqws2-strategy-mihomo (= версия)` в базе фида.
- **Правило:** новый внешний бинарник в компактный фид добавляется только с (a) SHA256-пином на каждую arch (пустой пин = отказ до заполнения), (b) `check_elf(... static=True)`, (c) записью в `base_modules`/`pinned` базового пакета, (d) тестами в `test-compact-feed.py` (отсутствует/пакет/несовпадение SHA256/не-ELF/непinned arch).
- **Проверка:** `python3 scripts/test-compact-feed.py` (24 passed, 4 новых mihomo-теста), `cargo test -p nfqws2-mihomo` (45 passed), `scripts/agent/hygiene.py` чисто.

## L-038 После успешного создания PR задача снимается с метки `agent:queue`; по
- **Область:** agents,pipeline
- **Наблюдение:** Задача 3 раз попадалась с уже открытым PR — значит её не убрали из очереди после создания PR и слот тратил попытки впустую. (по `agents/../outcomes.jsonl`, класс `pr_exists`)
- **Правило:** После успешного создания PR задача снимается с метки `agent:queue`; повторно в очередь её ставит только человек.
- **Проверка:** `gh issue list --label agent:queue` не содержит номеров с открытым PR.
- **Источник:** авто-урок `scripts/agent/learn.py`, порог 3 повторов.

## L-039 Выпиливание Go-движка из поставки — функциям инсталлятора, а не только коду
- **Область:** packaging,install.sh
- **Наблюдение:** `amneziawg-go` устанавливается `deps.sh`, но `packaging/install.sh`
  ещё содержал `cleanup_go_hooks()` и её вызов — обратную совместимость со старыми
  Go-хуками. При полном отказе от Go (change `rust-awg-selfheal`, пункты G3/G4)
  оба места нужно чистить: и установку в `deps.sh`, и очистку хуков в `install.sh`.
- **Правило:** удаление движка из поставки — это изменение `install.sh` (убрать
  `cleanup_go_hooks()` + вызов) и `deps.sh` (убрать `ensure_awg_engine`/скачивание
  `amneziawg-go`); каждая часть — отдельная задача change с собственным тестом.
- **Проверка:** `sh -n packaging/install.sh`, `scripts/agent/check.sh --fast` зелёный,
  тест `packaging/test-install-go-removal.sh` отсутствует на базе и проходит с фиксом
  (red→green через `red_green.sh`).

## L-040 Data-транспорт awg-engine: таймеры + peer-сессия поверх snow
- **Область:** rust,awg-engine
- **Наблюдение:** `crypto.rs` даёт handshake Noise IKpsk2 и `into_transport()`, но
  нет обёртки для шифрования/дешифрования пользовательских пакетов и таймеров
  handshake/rekey/keepalive/переотправок (задача 2.2.2 change `rust-awg-engine`).
- **Правило:** Data-транспорт построен на `snow::TransportState` (ChaCha20-Poly1305)
  без самописной криптографии. `TransportSession` инкапсулирует пара tx/rx +
  таймеры; `PeerTimers` ведёт handshake/rekey/keepalive и счётчик переотправок.
  Ключи не логируются (Debug маскируется).
- **Проверка:** `rust/awg-engine/tests/transport.rs` — loopback-тест двух
  экземпляров движка (handshake + ping-эхо через зашифрованный транспорт), все
  тесты зелёные, `cargo clippy -p n2s-awg-engine --all-targets -- -D warnings`
  и `cargo fmt --check` чистые.

## L-041 Пользовательский Rust-движок n2s-awg-engine вместо amneziawg-go
- **Область:** rust,awg-profile,panel
- **Наблюдение:** 2026-12-28 путь к бинарнику userspace-движка (`amneziawg-go`) был
  вкопан в cinco местах (`Runtime::new` в panel/http.rs, panel/dnsserver/http.rs,
  panel/cli.rs, `install.rs` имя в архиве, `launcher.rs` комментарий), хотя
  build-ресурсы поставляют `n2s-awg-engine`. Движок не искался по имени сборки.
- **Правило:** один источник имени бинарника — константа `ENGINE_BIN = "n2s-awg-engine"`
  в `nfqws2_awg_profile::runtime`; все четыре вызова `Runtime::new` и распаковка
  архива в `install.rs` используют её; внутри лаунчера пути к `amneziawg-go` нет
  (бинарник передаётся вызывающей стороной).
- **Проверка:** unit-тесты `launcher_starts_n2s_awg_engine_not_amneziawg_go` и
  `engine_path_uses_build_resource_binary_name`, `cargo test -p nfqws2-awg-profile`,
  `cargo test -p nfqws2-strategy`, полный `scripts/agent/check.sh` зелёный.

## L-042 Preflight движка — только из `Runtime::engine`, не своя проверка файлов
- **Область:** rust,panel,preflight
- **Наблюдение:** 2026-12-29 `rust/panel/src/preflight.rs` сам проверял `sys/module/amneziawg` и `engine["installed"]` и печатал «Rust-движка в сборке нет / выбран amneziawg-go», хотя выбор движка уже живёт в `Runtime::engine()` (`select_engine`). Preflight и запуск туннеля могли разойтись.
- **Правило:** preflight обязан читать `engine`/`reason` из `Runtime::engine()` и интерпретировать значения `native-firmware`/`rust-userspace`/`kernel`/`none`; при `none` — явная ошибка выбора движка со ссылкой на kmod-amneziawg или встроенный Rust-движок. Не дублировать детект модуля/бинарника.
- **Проверка:** тест `preflight_engine_absence_reports_selection_error` в `rust/panel/src/preflight.rs` (mock Runner через `AppState::open`, пустой корень → `awg-engine.ok == false`, detail содержит «ошибка выбора движка»).

## L-044 Свободное имя `awgN` проверяется перед созданием, а не после
- **Область:** awg-engine,awg-profile,start
- **Наблюдение:** 2026-12-29 перед созданием `awgN` userspace-движком не было проверки занятости имени. Запуск `launcher::spawn` на занятом/чужом интерфейсе мог бы перехватить его без удаления, но тихо — без явного отказа.
- **Правило:** перед `launcher::spawn` (`start_router`, userspace-ветка) вызывать `nfqws2_awg_engine::iface_check::check_interface`: `/sys/class/net/<iface>` не существует, сокет не занят (`ip link show` через `Runner`), маркер владельца `<root>/var/run/amneziawg/<iface>.n2s-owner` свободен. `nwg*` никогда не проверяется и не трогается. Ошибка — явная, без удаления и перепривязки.
- **Проверка:** тесты `engine_refuses_foreign_interface`, `engine_skips_occupied_name`, `nwg_interface_never_checked` в `rust/awg-engine/tests/iface.rs` (красные на базе, зелёные после фикса), `cargo test -p nfqws2-awg-engine`, `cargo test -p nfqws2-awg-profile`, полный `scripts/agent/check.sh` зелёный.

## L-043 Не реализовывать дважды — проверить задачу на базе перед кодом
- **Область:** awg-engine,tasks
- **Наблюдение:** пункт 3.1.1 change `rust-awg-engine` уже реализован на базе: `a70fe6d` (`native_firmware_does_not_start_engine` в `rust/awg-profile/tests/native_engine_not_started.rs`), `35243d2` (статус `engine`/`reason` в `GET /api/awg2`, тест `awg2_status_exposes_engine_choice_and_reason` в `rust/panel/src/awg_profiles/tests.rs`), а также `engine_status_reports_native_firmware_without_own_engine` и `native_awg_detected_when_ndm_kernel_and_xt_wgobfs` в `runtime.rs`.
- **Правило:** перед началом правки проверить, не закрыта ли задача существующими коммитами (git-история, тесты, гейт на базе). Если поведение уже покрыто — не писать дублирующий код, закрыть чеклист.
- **Проверка:** `cargo test --locked -p nfqws2-awg-profile` и `cargo test --locked -p nfqws2-strategy awg2_status_exposes_engine_choice_and_reason` зелёные; `scripts/agent/check.sh --fast` зелёный.

## L-044 Зависший таймаут 3× — проверить, не сделан ли пункт уже на базе
- **Область:** awg-engine,mihomo,tasks
- **Наблюдение:** пункт 4.1.1 change `rust-awg-engine` трижды уходил в таймаут раннера (40 мин), потому что агент находил код уже готовым: `Target::Mihomo`, `check_target_conflict`, `mihomo_hooks` и тесты `mihomo_target_tests` (`rust/awg-rules/src/kernel/plan.rs`) пришли ещё в `d539013` (mihomo 3.1, PR #95).
- **Правило:** если задача про стыковку «X не занимает интерфейс/таблицу Y», сначала искать готовые тесты/проверки на базе; если покрыто — закрыть пункт `[x]` с ссылками на существующие тесты, а не переписывать.
- **Проверка:** тесты `mihomo_target_validates_and_coexists_with_awg_zones`, `zone_cannot_target_awg_and_mihomo_at_once`, `mihomo_hooks_use_dedicated_table_and_leave_firmware_policies_alone` в `rust/awg-rules/src/kernel/plan.rs` зелёные в CI; `scripts/agent/check.sh --fast` зелёный.

## L-045 `iface_source` фиксируется при выборе пути прошивки
- **Область:** awg-profile,start
- **Наблюдение:** при успешном старте нативного пути прошивки (Keenetic `nwg*` / `kmod-amneziawg`) в `start_router` не фиксировалось, что профиль ушёл на `firmware` — `config.iface_source` в `awg.json` оставалось пустым/awg*.
- **Правило:** после успешного `start_kernel` в ветке `firmware` в `start_router` записать `config.iface_source = "firmware"` для строки профиля в документе (если профиль есть в документе). Тихий пропуск, если профиля нет в документе.
- **Проверка:** тест `start_router_records_firmware_iface_source_when_native_used` в `rust/awg-profile/src/client/linux.rs` (красный на базе, зелёный после фикса), `cargo test --locked -p nfqws2-awg-profile`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo fmt --check`.

## L-046 Документация матрицы выбора движка (пункт 4.2.1 change `rust-awg-engine`)
- **Область:** docs/contracts, rust/awg-profile
- **Наблюдение:** 4.2.1 требует показать движок и причину выбора в статусе роутера + матрицу в `docs/contracts.md`. Код и тесты `engine`/`reason` уже были в `runtime.rs::engine_for` (пункты 1.3, 4.1.x) — осталось задокументировать матрицу и закрыть тестами оставшиеся строки (OpenWrt без ядра → `rust-userspace`, без артефакта → `none`).
- **Правило:** перед кодом проверить, не реализовано ли уже на базе — документация и тест закрывают то, что код уже делает.
- **Проверка:** `cargo test --locked -p nfqws2-awg-profile engine_for` (включая новые тесты матрицы), `scripts/agent/check.sh --fast` зелёный, чекбокс 4.2.1 в `tasks.md` закрыт.

## L-047 SHA256-пин самосборного бинаря зависит от путей тулчейна
- **Область:** release, ci, feed, awg-engine
- **Наблюдение:** 2026-12-28/30 `rust-release.yml` падал на `build-compact-feed: awg-engine SHA256 0db600… != expected 8cdc…/ae2596…`. Причина не в изменении исходников `rust/awg-engine`: `-Zbuild-std` встраивает в панику абсолютный путь `rust-src` (`$RUSTUP_HOME/toolchains/...`), поэтому бинарь на self-hosted runner (`/home/runner/.rustup`) отличается от собранного локально (`/mnt/data/caches/.rustup`) байт-в-байт. Плюс пины были сняты с другой сборки (zig/локальный muslsf) и с профилем LTO, отличным от фид-сборок ARM.
- **Правило:** для mips (`-Zbuild-std`) ремапить sysroot (`--remap-path-prefix=<sysroot>=/rustc`); пины снимать с реальных фид-сборок (все архитектуры, оба toolchain mipsel, тот же профиль LTO); при изменении `rust/awg-engine` обновлять пины в том же PR (гейт C23), а job `compact.yml awg-engine` сверяет хэши с пинами на каждом PR.
- **Проверка:** локальные сборки `n2s-awg-engine` под muslsf-gcc (`d6ffc0c0…`) и zig cc (`beec6922…`), aarch64 (`71959c2d…`), armv7 (`2c9a9806…`) совпадают с `AWG_ENGINE_SHA256`; `python3 -m unittest discover -s scripts/agent/tests -p 'test_hygiene_awg_pins.py'` и `scripts/agent/check.sh --fast` зелёные.


## L-048 Общий путь установки модулей проверяет static ELF, а не только ident
- **Область:** modules, install, release
- **Наблюдение:** вынос `awg_profiles/install.rs::unpack` в `modules::install` с `check_elf` + `static` (аналог `scripts/rust_release_elf.py`) потребовал читать заголовки программы ELF: `ET_EXEC`/`ET_DYN`, отсутствие `PT_INTERP`, наличие `PT_LOAD`. Старые тестовые фикстуры-«blob» из одного ident перестали проходить — их надо собирать с одним `PT_LOAD`.
- **Правило:** тестовая ELF-фикстура обязана иметь полный минимальный заголовок и таблицу program headers под архитектуру хоста; проверка static ELF — часть общего `modules::install`, а `awg_profiles/install.rs` переиспользует `unpack_archive`, а не держит копию.
- **Проверка:** `cargo test --locked -p nfqws2-strategy modules::install` и `awg_profiles::install` зелёные; `scripts/agent/check.sh --fast`.

## L-049 Откат при установке модуля: `.prev-<ts>` + проба версии + проверка места
- **Область:** modules, install
- **Наблюдение:** 2.2 «Откат при ошибке» требует, чтобы при неудачной проби версии нового бинаря старый файл восстанавливался, а `modules.json` не менялся. `state::detect_with` запускает реальный бинар для пробы версии — файл должен быть валидным статическим ELF под хост, иначе состояние `error`/`unknown` и откат.
- **Правило:** `install_binary(module, dst, |dst| install(dst))` перед подменой копирует текущий файл в `<name>.prev-<ts>`, проверяет свободное место (`statvfs` `f_bavail*block` ≥ 64 МБ), после установки делает `state::detect_with` с шовом `probe_version`; при `Ready`/`UpdateAvailable` `.prev` удаляется, иначе — откат на `.prev` и ошибка. `modules.json` пишется только после успешной установки (вызывающий код это делает отдельно).
- **Проверка:** `cargo test --locked -p nfqws2-strategy modules::install` (`install_binary_keeps_previous_when_probe_fails`, `install_binary_removes_prev_on_success`, `ensure_free_space_rejects_when_too_little`) зелёные; `scripts/agent/check.sh --fast` зелёный.

## L-050 Модуль без `--version`: `unknown` — штатное состояние, не провал установки
- **Область:** modules, awg-profile
- **Наблюдение:** у `n2s-awg-engine`/`awgtun-cli` нет `--version`, поэтому после установки из ресурсов сборки детект даёт `state=unknown` (версия пакета есть только при установке из фида), а `install_binary` считал `unknown` провалом и откатывал новый бинарь. Отключение движка в `modules.json` должно доходить до `Runtime::engine_for` (флаг в `Runtime` + синхронизация в `POST /api/modules/{id}/enabled` и при старте панели), иначе выбор движка остаётся прежним.
- **Правило:** для модуля без пробы версии установка принимает `unknown` (ELF уже проверен), а явное поле `sha256` статуса идентифицирует файл; отключение модуля движка не удаляет файл, а выключает его из выбора с `reason="модуль отключён"` при отсутствии альтернативы.
- **Проверка:** `cargo test --locked -p nfqws2-awg-profile engine_for_reports_module_disabled_without_alternative`; `cargo test --locked -p nfqws2-strategy modules::` (`engine_detect_*`, `enabled_toggle_disables_engine_module_in_runtime`).

## L-051 `cargo test <фильтр>` с нулём совпадений возвращает rc=0 — red→green по новому тесту без проверки счётчика слабый
- **Область:** gate, red_green
- **Наблюдение:** `red_green.sh` гоняет `TEST_CMD` на базе, где нового теста ещё нет: фильтр cargo находит 0 тестов, печатает `running 0 tests` и завершается с кодом 0. Красный прогон формально «не упал», а зелёный с несколькими тест-бинами (`--lib` + integration) содержит `running 0 tests` в интеграционных бинах → гейт бракует доказательство как слабое.
- **Правило:** `TEST_CMD` для нового cargo-теста должен и падать на базе, и не печатать пустых бинов: `cd rust && cargo test --locked -p <crate> --lib <filter> 2>&1 | grep '<N> passed'` (и так же для бинарей: `--bin <name>`). `grep -q` подавляет вывод: оба лога пусты, `red_green.sh` бракует их как совпавшие.
- **Проверка:** `scripts/agent/red_green.sh --task openspec-next-module-registry-3-1 --cmd "cd rust && cargo test --locked -p nfqws2-awg-profile --lib engine_for_reports_module_disabled_without_alternative 2>&1 | grep '1 passed'"` → RED→GREEN.

## L-052 Пакетные модули (`kind=Package`) детектируются по исполнителю `modules/<id>/nfqws2-<id>`
- **Область:** modules, packages, state
- **Наблюдение:** `verify_module` в `packages.rs` и детект модулей проверяли одно и то же двумя копиями; у `Package`-модуля нет `binary` и `paths`, поэтому общий путь `detect_full`/`install::target_path` для него неприменим (нужен только фид).
- **Правило:** исполнитель пакетного модуля проверяется в одном месте (`state::verify_package_worker(root, id)`: исполняемый и непустой, `root = assets::module_dir()`), им пользуются и `packages::verify_module`, и `state::detect_package_in`; путь бинаря для установки запрашивается только для источников `build`/`release` (`http::install_target`).
- **Проверка:** `cd rust && cargo test --locked -p nfqws2-strategy --bin nfqws2-strategy package_module_` (8 тестов: реестр, absent/ready/disabled/update_available/unknown/error, verify-исполнитель, установка из фида без бинаря, `/api/modules` + enabled) и `cargo test --locked -p nfqws2-strategy packages::` / `preflight::` зелёные.

## L-053 Неподдерживаемая архитектура в фиде — явное множество, а не пустой пин SHA256
- **Область:** modules, feed
- **Наблюдение:** `MIHOMO_SHA256["armv7"] = ""` с комментарием не отличался для теста/кода от «забыли запинить»: ошибка предлагала задать пин вместо явного «архитектура не поддерживается». Согласованность реестра с фидом ничем не проверялась.
- **Правило:** в `scripts/build-compact-feed.py` неподдерживаемые архитектуры перечисляются множеством (`MIHOMO_UNSUPPORTED`) и отсекаются отдельной веткой до проверки пина; тест `test_module_registry_*` в `scripts/test-compact-feed.py` сверяет каждый `feed_package` из `REGISTRY` с выхлопом сборки фида и требует непустой 64-hex пин для каждой поддерживаемой архитектуры.
- **Проверка:** `python3 scripts/test-compact-feed.py CompactFeedTest.test_module_registry_feed_packages_are_built CompactFeedTest.test_module_registry_sha256_pins_cover_supported_arches` и весь `python3 scripts/test-compact-feed.py` зелёные.

## L-054 Доступная версия модуля — из `list-upgradable` фида; стенд mipsel через binfmt_misc
- **Область:** modules, install, stand
- **Наблюдение:** `state::detect` умел `update_available`, но в продакшене `available_version` всегда передавался `None`: `GET /api/modules` и `POST /api/modules/{id}/update` не спрашивали фид, поэтому гейт обновления всегда давал 409. На стенде mihomo `mihomo -v` даёт `v1.19.36`, а версия фид-пакета — `2.1.59`, но `opkg list-upgradable` отдаёт строку только при реально доступном обновлении, так что сравнение `version` с `available_version` работает только вместе с этим фильтром.
- **Правило:** доступные версии модулей берутся из фида канала панели одним `opkg update` + `list-upgradable` (apk — `list --upgradable <pkg>`) и передаются в `detect` для `GET /api/modules`, `install/update/enabled`; при недоступном фиде карта пустая, без ошибки детекта. Стенд Proxmox: на хосте включён `binfmt_misc` `qemu-mipsel`, поэтому Entware mipselsf-k3.4 rootfs можно распаковать в chroot и гонять настоящие `opkg`/`mihomo`/панель без живой Keenetic (нужны `wget-ssl` + `ca-certificates` для HTTPS-фида и чистый `TMPDIR`).
- **Проверка:** `cargo test --locked -p nfqws2-strategy --bin nfqws2-strategy modules::install::tests::` (включая `available_versions_opkg_queries_feed_and_restores_conf` и `parse_upgradable_reads_opkg_and_apk_rows`); стенд `agents/evidence/openspec-next-module-registry-4-3-stand.json`.
