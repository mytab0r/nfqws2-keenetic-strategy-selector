# Конвейер агентов

Автоматизированный контур разработки: GitHub Actions + локальный раннер на
proxmox. Цель — чтобы любая модель, включая слабую, не могла ухудшить
репозиторий, а опыт накапливался.

## Схема

```mermaid
flowchart LR
  A[audit\nдетерминированный] -->|blocker| Q[issue\nagent:queue]
  Q --> P[plan\nLLM + пакет задачи]
  P --> I[implement\nLLM: тест → фикс]
  I --> V[verify\nred→green + гейт]
  V --> G[integrate\nPR в n2s]
  G --> L[learn\nуроки + ADR]
  L -.-> P
  I -.эскалация.-> E[escalations\nSTATUS: OPEN]
  V -.эскалация.-> E
  P -.эскалация.-> E
  E -.пересмотр решения.-> P
```

| Этап | Кто | Как | Гейт | Артефакт |
|---|---|---|---|---|
| audit | auditor | `scripts/agent/audit.py` | нет blocker | `agents/audit-report.json` |
| plan | task_packet.py (planner — manual) | детерминированно | контекст заполнен, нет «исследуй» | `agents/tasks/<slug>.md` |
| implement | implementer | LLM | `check.sh --fast` | diff + тест |
| verify | verifier | `scripts/agent/red_green.sh` | red и green | `agents/evidence/<slug>.json` |
| review | reviewer | manual (LLM-ревьюер не вызывается автоматически) | автоматического гейта нет; мерж по CI (C18) | комментарий в PR |
| integrate | integrator | `scripts/agent/runner.py` | CI зелёный | PR в `n2s` |
| learn | learn.py (chronicler — manual) | детерминированно | урок с правилом и проверкой | `agents/memory/lessons.md` |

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

Не «поправить на глаз», а остановиться: `agents/escalations/E-<slug>.md`
(`STATUS: OPEN`) → blocker в аудите и PR → planner пересматривает решение →
при смене контракта решает владелец → `STATUS: RESOLVED` + ADR.

## Что нужно, чтобы это работало автономно

1. Локальный раннер на proxmox по cron (например `*/15 * * * *`):
   `python3 /mnt/data/n2s-lab/src/scripts/agent/runner.py run --max 1`
   (нужны: `gh` под владельцем, `claude` CLI с подпиской, чистый worktree).
2. `agent-audit.yml` в GitHub Actions (уже есть): ежедневный аудит и постановка
   задачи в очередь.
3. Владелец: только разбор открытых эскалаций и ротация ключей
   (`docs/runbook-secrets.md`).
