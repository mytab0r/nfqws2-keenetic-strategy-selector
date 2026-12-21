# Конвейер агентов

Автоматизированный контур разработки: GitHub Actions + локальный раннер на
proxmox. Цель — чтобы любая модель, включая слабую, не могла ухудшить
репозиторий, а опыт накапливался.

## Схема

```mermaid
flowchart LR
  A[audit\nдетерминированный] -->|blocker| Q[issue\nagent:queue]
  Q --> P[plan\ntask_packet.py: пакет задачи]
  P --> I[implement\nLLM: тест → фикс + SELF_REVIEW]
  I --> V[verify\nred→green + полный гейт]
  V --> R[review\nreview.py: scope/evidence/self-review/контракт]
  R -->|APPROVE| G[integrate\nPR в n2s + CI rust/frontend/contracts/test]
  G --> L[learn\nlearn.py: уроки + ADR]
  L -.-> P
  I -.эскалация.-> E[escalations\nissue + E-*.md, не блокирует]
  V -.эскалация.-> E
  R -.эскалация.-> E
  E -.владелец/пересмотр.-> P
```

| Этап | Кто | Как | Гейт | Артефакт |
|---|---|---|---|---|
| audit | auditor | `scripts/agent/audit.py` | нет blocker | `agents/audit-report.json` |
| plan | task_packet.py (planner — автоматический) | детерминированно | контекст заполнен, нет «исследуй» | `agents/tasks/<slug>.md` |
| implement | implementer | LLM | `check.sh --fast` | diff + тест |
| verify | verifier | `scripts/agent/red_green.sh` | red и green | `agents/evidence/<slug>.json` |
| review | reviewer | автоматический `scripts/agent/review.py` (раннер + agent-guard CI) | self-review + scope/allowed_paths + evidence + `check.sh --fast` | вердикт `REVIEW APPROVE` / `CHANGES`, чек-лист PR |
| integrate | integrator | `scripts/agent/runner.py` | CI: `rust` + `frontend` + `contracts` + `test` зелёные | PR в `n2s` |
| learn | learn.py (chronicler — автоматический) | детерминированно | урок с правилом и проверкой | `agents/memory/lessons.md`, ADR |

Полная декларация — `agents/pipeline.yml`. Правила для агента — `AGENTS.md`.
Контракты — `docs/contracts.md`.

## Запуск

```sh
# аудит (детерминированный, без LLM)
python3 scripts/agent/audit.py
python3 scripts/agent/audit.py --json | head -40

# пакет задачи из находки
python3 scripts/agent/task_packet.py --list
python3 scripts/agent/task_packet.py --finding openspec.nodesign.mihomo-rust

# доказательство red→green
scripts/agent/red_green.sh --task demo --cmd 'cargo test -p nfqws2-core my_test'

# локальный раннер очереди
python3 scripts/agent/runner.py list
python3 scripts/agent/runner.py packet --issue 42        # dry-run: показать пакет
python3 scripts/agent/runner.py run --issue 42 --apply   # реально запустить claude -p
```

Два режима постоянно: `--fast` гейт перед коммитом и полный перед PR.

## Самообучение

- Уроки: `agents/memory/lessons.md` (append-only). Формат — `agents/roles/chronicler.md`.
  Урок без «Правило» и «Проверка» отклоняется аудитом.
- Решения: `agents/memory/decisions/` (ADR, `0001-…`).
- Пакеты задач подмешивают релевантные уроки по области, промпт —
  `agents/PROMPT.md`.

## Эскалация

Не «поправить на глаз» и не «остановиться»: `agents/escalations/E-<slug>.md`
(`STATUS: OPEN`) + issue владельцу, но агент продолжает остальную работу, а пул
берёт другие задачи. При смене контракта решает владелец; закрытие —
`STATUS: RESOLVED` + ADR. Эскалация не блокирует аудит и конвейер (severity warn).

## Непрерывность и субагенты

Не уверен — выясни сам (код, тесты, логи, API, документы, сеть), проверь самую
дешёвую гипотезу, действуй, зафиксируй ADR. Запускай сабагентов для
параллельного исследования/проверки; сабагент отчитывается основной сессии;
основная сессия оркестрирует и не останавливается, пока все шаги не сделаны и
не доказаны тестами. Отчёт — только «что проверено и какими командами».

## Что нужно, чтобы это работало автономно

1. Локальный раннер на proxmox по cron (например `*/15 * * * *`):
   `python3 /mnt/data/n2s-lab/src/scripts/agent/runner.py run --max 1`
   (нужны: `gh` под владельцем, `claude` CLI с подпиской, чистый worktree).
2. `agent-audit.yml` в GitHub Actions (уже есть): ежедневный аудит и постановка
   задачи в очередь.
3. Владелец: только разбор открытых эскалаций и ротация ключей
   (`docs/runbook-secrets.md`).
