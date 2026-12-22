# Multi-Agent PR Policy

This document defines the branch conventions, merge rules, and agent ownership model for automated and semi-automated work in this repository.

## Branch Convention

- **Agent branches**: `task/<short-slug>` — one agent owns one branch and one set of files.
  - Example: `task/ci-rust-tests`, `task/frontend-build-fix`
- **Integration branch**: `n2s` — all agent branches target `n2s` via PR.
- **Release feed branch**: `gh-pages` — **never a PR target**. This branch is updated only by the `install-site` workflow after successful releases.

## Agent Ownership

- One agent = one branch = one coherent change.
- An agent must not touch files outside its assigned scope.
- If a change spans multiple logical areas, split into multiple PRs or coordinate via the main session.

## Merge Rules

- `allow_auto_merge: true` — enabled on the repository.
- `delete_branch_on_merge: true` — enabled on the repository.
- Auto-merge **may only be turned on** for a PR whose required checks are green.
- Auto-merge is performed by `.github/workflows/automerge.yml` (`pull_request` on `n2s`): it waits for `rust`, `frontend`, `contracts` and `test` check-runs on the PR head SHA to succeed, requires the PR checklist in the body to have no unchecked boxes, and then squash-merges with the head SHA pinned. Unticked checklists or failed checks are skipped without merging (visible in the step summary). Merge/API operations use the owner's personal token from repo secret `AUTOMERGE_TOKEN` (never the bot `github.token`); if the secret is missing the workflow fails without merging.
- Триггер — `pull_request` (не `pull_request_target`): в этом форке `pull_request_target` падает со `startup_failure`; job выполняется только для веток этого же репозитория (`head.repo.full_name == github.repository`), форки без секретов.
- No branch protection or rulesets that could block pushes to `n2s` or `gh-pages`.
- No merge queue.

## Review

- Ревью автоматическое и детерминированное: `scripts/agent/review.py`
  (self-review `SELF_REVIEW:`, границы diff/allowed_paths, evidence red→green,
  `check.sh --fast`) запускается раннером перед созданием PR и в CI
  (`agent-guard.yml` для веток `task/*`). Границы `allowed_paths` раннер берёт
  из пакета; в CI они проверяются, если пакет `agents/tasks/<slug>.md` есть в
  ветке, а служебные файлы (`agents/evidence/*`, `CHANGELOG.md`, память/эскалации)
  из scope исключены. Роль `reviewer` — automatic, LLM и человек не требуются.
- План (`task_packet.py`) и chronicler (`learn.py --apply`) тоже автоматические.
  Гейт мержа — обязательные детерминированные проверки CI ниже (C18).

## Required Checks for Auto-Merge

For `n2s`:
- `rust` (ci.yml: fmt, clippy, core tests on self-hosted runner)
- `frontend` (ci.yml: npm test + build:compact)
- `contracts` (agent-guard.yml: `scripts/agent/check.sh --fast` + review-гейт для `task/*`)
- `test` (aggregator `compact.yml`: `test-host` — Rust workspace тесты/сборка нужных бинарей, frontend `npm test` + `build:compact`, упаковочные/Python-проверки и host-интеграция панели; `mips` — сборка/проверка только `mipsel`; оба фильтруются по изменённым путям `scripts/ci-scope.py`; `openwrt`/`test-arm64`/`test-armv7`/`test-standalone` — только тег `v*` или `workflow_dispatch` (финальный релиз); legacy-Go шаги исключены как read-only и некомпилируемые — см. ADR 0004, 0005).
- На каждом PR в `n2s` присутствуют все обязательные checks; отсутствующая проверка = не мержим (fail-closed).

For `release.yml` (tag pushes):
- All jobs in the release workflow must pass.

## PR Template

See `.github/pull_request_template.md` for the checklist every PR must satisfy.

## GitHub Settings Applied

- `allow_auto_merge: true`
- `delete_branch_on_merge: true`
- `allow_merge_commit: true` (default, unchanged)
- `allow_squash_merge: true` (default, unchanged)
- `allow_rebase_merge: true` (default, unchanged)
- No branch protection on `n2s` or `gh-pages`
- No merge queue
## Проверка перед коммитом

Проверять надо ровно то, что собирает продукт, а не то, что собирается по умолчанию:

```
cargo clippy --locked --all-targets -- -D warnings
cargo check --locked --no-default-features --features nfqws2-strategy/compact -p nfqws2-strategy
```

`--all-targets` ловит тестовые цели, `--features nfqws2-strategy/compact` — роутерную сборку. За 2026-12-11 три агента отчитались «зелёно», проверив одну цель без фич: дважды это стоило сломанной сборки, один раз — поломки в тестах.

## Локальный гейт (обязателен для агентов)

```sh
scripts/agent/install-hooks.sh   # один раз на клон: включает .githooks
scripts/agent/check.sh --fast    # перед каждым коммитом (хук делает это сам)
scripts/agent/check.sh           # перед PR: + cargo fmt/clippy/compact/tests + frontend
```

Контракты и их проверки — `docs/contracts.md`. Правила для любого агента —
`AGENTS.md`. Красный гейт = нет коммита и нет PR.
