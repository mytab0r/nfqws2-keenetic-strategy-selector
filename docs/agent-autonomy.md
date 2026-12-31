# Автономный пул агентов

Как n2s-lab делает задачи сам: без человека, без «спросить разрешения»,
но с предохранителями. Всё, что описано ниже, живёт в репозитории;
на proxmox — только cron и `n2s-agent-runner.sh` (тонкая обёртка).

```mermaid
flowchart TD
  cron["cron */10: n2s-agent-runner.sh"] --> tick["autonomy.py tick"]
  tick --> doc["1. doctor: gh, claude, диск, git"]
  doc -->|проблемы| own["issue escalation<br/>«супервизор не может работать»"]
  doc -->|ок| sess["2. sessions: кто сейчас пишет в репо"]
  sess --> left["3. leftovers: висяки без сессии"]
  left -->|старше 3 ч| salv["salvage/&lt;ts&gt;: сохранить и очистить"]
  left -->|сессия жива| skip["слоты не запускаем"]
  left -->|чисто| reclaim["reclaim_stale_wip: зависший agent:wip > 60 мин → очередь/эскалация"]
  reclaim --> slots["4. slots: свободные слоты 1..N"]
  slots --> run["slot-run.sh N issue"]
  run --> wt["git worktree slot-N<br/>(свой checkout, главное дерево не трогаем)"]
  wt --> claude["claude -p (лимиты — провайдер 9router)"]
  claude --> gate["check.sh --fast → red_green → check.sh"]
  gate -->|зелено| review["review.py (авто): self-review + scope + evidence + контракт"]
  review -->|APPROVE| pr["PR + Closes #N → CI rust/frontend/contracts/test → automerge"]
  review -->|CHANGES| retry["повторная попытка (cap 3 → escalation)"]
  gate -->|красно| esc["agents/escalations/E-&lt;slug&gt;.md + issue escalation<br/>(не блокирует другие задачи)"]
  run -->|rc=1/3 N раз подряд| blk["agent:queue снят + метка escalation"]
  run -->|rc=0/2| wr["agent:waiting-review"]
  tick --> plan["plan: audit.py → openspec.next.*"]
  plan --> cm["5. close-merged: закрыть issue смерженных PR"]
  prc["PR closed unmerged"] -->|agent-pr-closed.yml| requeue["agent:queue + retry-N<br/>cap → escalation"]
  cm --> learn["6. learn.py: статистика, авто-уроки + ADR"]
  tick --> st["7. status.py: панель STATUS + issue"]
```

## Один тик (каждые 10 минут)

| Шаг | Что делает | Где код |
|---|---|---|
| doctor | `gh auth`, `claude --version`, свободное место ≥ 5 ГБ, `git fetch`; при сбое — issue `agent:queue` (дедуп по заголовку) | `autonomy.py:doctor` |
| sessions | ищет живые сессии: процессы `claude`/`t3` с cwd в репозитории и транскрипты `~/.claude/projects/-mnt-data-n2s-lab-src/*.jsonl`, изменённые < 15 мин назад | `autonomy.py:live_sessions` |
| leftovers | если дерево грязное и сессии нет, а файлы старше 3 ч — сохраняет их в ветку `salvage/<ts>`, чистит дерево, заводит issue; если сессия жива — не трогает | `autonomy.py:handle_leftovers` |
| reclaim-wip | задача с `agent:wip` без живого слота (процесс/раннер умер) старше `N2S_WIP_STALE_MIN` возвращается в `agent:queue` с attempts++/backoff; на cap — `escalation`; конвейер не ждёт её вечно | `autonomy.py:reclaim_stale_wip` |
| slots | свободные слоты (flock `agent-state/locks/slot-N.lock`) берут до N задач `agent:queue` по приоритету severity + возраст (starvation-protection: старые задачи обгоняют свежий blocker), с exponential backoff по attempts; задачи с пересекающейся областью одновременно не берутся. Ёмкость (`scripts/agent/capacity.py`): при `load1 > 8`, `ALERT` в `/var/log/orphan-reaper.log` или занятых слотах нелокальная задача уходит в очередь G1zm0 (`agent-state/g1zm0-queue.jsonl`), локальные правки `/mnt/data/n2s-lab/src` — defer/local | `autonomy.py:fill_slots`, `capacity.py` |
| close-merged | закрывает issue, чьи PR уже смержены в `n2s` (GitHub сам этого не делает: `Closes #N` работает только для PR в default-ветку `main`) | `autonomy.py close-merged` |
| slot-run.sh | держит flock слота, запускает раннер в worktree, переводит FSM: `rc=0/2` → `agent:waiting-review` (attempts сброшен); `rc=1/3/*` → attempts++ + backoff; `rc=4` (бюджет) → без попытки; `attempts >= N2S_ATTEMPTS_CAP` → снять `agent:queue`, метка `escalation` | `scripts/agent/slot-run.sh` |
| plan | берёт **следующую** невыполненную задачу каждого `openspec/changes/*/tasks.md` (одну на change, не больше), кладёт в очередь как находку `openspec.next.<change>.<N-M>`. Задачи «только по команде владельца» и со словом «вручную» пропускаются. Это и есть источник движения вперёд: планировщика-LLM в коде нет | `audit.py:audit_openspec` |
| review | автоматический детерминированный гейт `scripts/agent/review.py` (self-review `SELF_REVIEW:`, diff/allowed_paths, evidence red→green, `check.sh --fast`) в раннере перед PR и в `agent-guard.yml` для `task/*`; scope в CI действует при наличии `agents/tasks/<slug>.md`; LLM/человек не нужны | `scripts/agent/review.py` |
| agent-pr-closed.yml | PR закрыт без мержа → issue возвращается в `agent:queue` (метка `agent:retry-N`), после cap → `escalation` | `.github/workflows/agent-pr-closed.yml` |
| learn | считает статистику из `outcomes.jsonl`; класс отказа, повторившийся ≥ 3 раз, сам оформляется уроком (ветка `learn/<ts>` + PR); ADR/уроки пишутся автоматически в рамках задачи/PR | `learn.py` |
| status | обновляет `STATUS.md` и issue с меткой `status` | `status.py --publish` |

## Сессии и слоты не мешают друг другу

- Слот работает в **отдельном `git worktree`** `worktrees/slot-N`. Главное дерево
  (`/mnt/data/n2s-lab/src`) остаётся за живыми сессиями.
- Каталог слота постоянный: `slot-1`, `slot-2`, … Он переиспользуется между
  задачами, чтобы cargo видел неизменённые файлы и не собирал всё с нуля
  (кэш — `/mnt/data/caches/n2s-target/wt-<hash пути>`; путь должен быть стабильным).
- `frontend/node_modules` в worktree — симлинк на главное дерево (иначе полный
  гейт падает: `npm … No such file or directory`).
- Если в главном дереве есть свежие незакоммиченные файлы — слоты не
  запускаются совсем (мы не знаем, что сессия с ними сделает).

## Что видно человеку

- issue `status` (#16) — панель: гейт, находки аудита, очередь, слоты, эскалации, стоимость;
- `/var/log/n2s-agent-runner.log` — решения супервизора;
- `/var/log/n2s-agent-slot-N.log` — вывод агента в слоте N;
- `agents/evidence/<slug>.json` — red→green, `<slug>.agent-log.json` — ответ агента;
- `agent-state/costs.jsonl` — стоимость каждого запуска, `agent-state/outcomes.jsonl` — исходы;
- `agent-state/salvage.jsonl` — что и когда спасено из висяков;
- `agent-state/g1zm0-queue.jsonl` — задачи, отложенные на делегирование G1zm0
  (`environmentId`, выбранный `url` с LAN-фолбэком);
- `agents/escalations/E-*.md` и issue с меткой `escalation` — что ждёт решения владельца/planner; конвейер и аудит это не блокирует, остальные задачи едут дальше.

## Настройки (окружение cron-скрипта)

| Переменная | По умолчанию | Смысл |
|---|---|---|
| `N2S_ATTEMPTS_CAP` | 3 | сколько отказов (`rc=1/3/*`, review CHANGES) терпим, потом эскалация |
| `N2S_WIP_STALE_MIN` | 60 | сколько минут зависший `agent:wip` без слота терпим до возврата в очередь |
| `N2S_RETRY_BASE_MIN` | 5 | база exponential backoff: 5, 10, 20 мин (cap 60) |
| `N2S_STARVATION_H` | 96 | горизонт age-бонуса приоритета, ч |
| `N2S_SLOTS` | 2 | сколько задач параллельно |
| `N2S_ACTIVE_MIN` | 15 | сессия считается живой, если писала меньше N минут назад |
| `N2S_STALE_MIN` | 180 | висяк: файлы без сессии старше N минут |
| `N2S_DAILY_BUDGET` | inf | локальный потолок расходов LLM в сутки, $; по умолчанию выключен — лимиты задаёт провайдер (9router) |
| `N2S_AGENT_BUDGET` | 0 | локальный потолок на один запуск, $ (`--max-budget-usd`); 0/inf — не передавать |
| `N2S_AGENT_MODEL` | sonnet | модель агента |
| `N2S_AGENT_TIMEOUT` | 5400 | таймаут одного запуска `claude`, с |
| `N2S_LESSON_THRESHOLD` | 3 | сколько повторов отказа нужно для авто-урока |

Переопределяются в `/opt/hermes-ops/agent.env` (не в репозитории).

## Как поставить задачу

1. Найти проблему: `python3 scripts/agent/audit.py` (или руками).
2. Завести issue с меткой `agent:queue` и телом с пакетом задачи
   (`finding:`, `where:`, `test_hint:` — см. `agents/templates/`).
3. Дальше само: тик возьмёт задачу, слот отработает, PR откроется, автомерж
   сольёт после зелёного CI.

## Как остановить

- `crontab -e` — закомментировать строку `n2s-agent-runner.sh`;
- снять метку `agent:queue` с issue — задача больше не берётся;
- `touch agent-state/STOP` — не используется: остановка только через cron/метки,
  чтобы не было «тихо выключенного» состояния.

## Чего супервизор НЕ делает

- не пишет в живую T3-сессию (у T3 нет API для инъекции текста) — вместо этого
  висяки сохраняются в `salvage/<ts>`, а сессии оставлено правило «уходя — коммить»;
- не останавливает пул из-за эскалации: `escalation` = issue+файл владельцу, остальные задачи берутся дальше;
- не мержит PR в обход гейта: мерж только через `automerge.yml` по зелёным проверкам (C18);
- не переписывает историю и не ротирует ключи (`docs/runbook-secrets.md`);
- не запускает второй экземпляр слота: занятость — через `flock`.
