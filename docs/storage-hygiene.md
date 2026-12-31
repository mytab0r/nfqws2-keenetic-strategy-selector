# Гигиена диска и git (n2s-lab)

Причина инцидента 2026-12-24: на `proxmox:/mnt/data` накопилось ~430 ГБ — 124 ГБ
cargo-кэшей в трёх каталогах, 9.8 ГБ worktree в `src/.claude/worktrees`, 139 веток
(из них 17 worktree), 14 ГБ `agent-accept`, 8 ГБ `caches/tmp`. Уборка без фикса
механизмов воспроизводит мусор заново, поэтому владельцы и правила закреплены в коде.

## Кто что создаёт и кто теперь убирает

| Объект | Кто создаёт | Правило уборки | Код |
|---|---|---|---|
| `worktrees/slot-N` | `runner.py --worktree` (слоты, `learn.py`) | **постоянные** (кэш сборки), не удаляются; переиспользуются `git reset --hard` | `autonomy.py:prune_worktrees` |
| `src/.claude/worktrees/*` | ручные/агентские сессии, `git worktree add` | удаляется, если процесс с cwd внутри не живёт, дерево чистое и коммит влит в `origin/n2s` **или** старше `N2S_WORKTREE_TTL_DAYS` (14) | `autonomy.py:prune_worktrees` |
| `/mnt/data/t3/worktrees/*` | T3 Code (`t3/<thread>`, `task/*`) | то же; текущий/живой тред защищён проверкой `/proc/*/cwd` | `autonomy.py:prune_worktrees` |
| локальные/remote ветки | `runner.py`, `learn.py`, `release.py`, сессии | влитые в `origin/n2s` — удаляются; невлитые старше `N2S_BRANCH_TTL_DAYS` (14) — тег `archive/<branch>` и удаление; защищены `n2s/main/main-sync/gh-pages`, текущая, занятые worktree, ветки открытых PR; при недоступном `gh` невлитые не трогаем (fail-closed) | `autonomy.py:prune_branches`, вызывается из `close_merged` и `prune` |
| `CARGO_TARGET_DIR` | `check.sh`, CI (`ci.yml`), `nightly.yml`, `rust-release.yml` | **один** на хост: `/mnt/data/caches/n2s-target`, внутри — подкаталог `wt-<hash пути worktree>` на каждое дерево (`scripts/agent/cargo-target.sh`: cargo переиспользует артефакт с чужим `CARGO_MANIFEST_DIR` между worktree); лимит `N2S_CARGO_TARGET_MAX_GB` (60) → `cargo clean`; локальный `src/target` тоже под лимитом | `autonomy.py:prune_caches`, `scripts/agent/check.sh` |
| `caches/tmp`, `n2s-lab/agent-accept` | `TMPDIR` сборок, клон gh-pages из `rust-release.yml` (`mktemp -d`), ручные приёмки агента | `trap` в workflow убирает клон при падении; дети/каталог старше `N2S_TMP_TTL_DAYS` (3) удаляются | `autonomy.py:prune_caches` |
| `/mnt/data/tmp/flash_rec` | владелец (ddrescue образы `sdf`) | **не трогаем** — не кэш панели | — |

Проверки перед сборкой: `check.sh` отказывается запускать cargo, если на разделе
`CARGO_TARGET_DIR` меньше `N2S_MIN_FREE_MB` (5120 МБ), и ставит `TMPDIR` на
`/mnt/data/caches/tmp`, чтобы rust-тесты не забивали маленький `/`. Права на общий
target: владелец `runner:runner`, группы с setgid + `umask 002`, чтобы root (cron
автономии) и `runner` (GitHub Actions) не блокировали друг друга.

## Как запускать

```sh
python3 scripts/agent/autonomy.py prune --dry-run        # всё: worktrees, ветки, кэши/tmp
python3 scripts/agent/autonomy.py prune                  # то же реально
python3 scripts/agent/autonomy.py prune-branches --dry-run
python3 scripts/agent/autonomy.py prune-caches --dry-run
```

`tick` вызывает `prune_caches` перед `doctor` (свободное место), `prune_worktrees`
каждый тик и `prune_branches` внутри `close_merged`. Пороги переопределяются в
`/opt/hermes-ops/agent.env`: `N2S_WORKTREE_TTL_DAYS`, `N2S_BRANCH_TTL_DAYS`,
`N2S_CARGO_TARGET_MAX_GB`, `N2S_TMP_TTL_DAYS`, `N2S_MIN_FREE_MB`.

## Разовая уборка (2026-12-24)

Порядок: фикс + тесты → `prune --dry-run` → `archive/<branch>` для невлитых веток →
`prune` → удаление `src/target` (`cargo clean`) и дублей кэша (`n2s-rust-release`,
`/mnt/data/ci/target`) → `agent-accept`/старые файлы `caches/tmp`. `flash_rec` не тронут.
Ветки `main`, `main-sync`, `task/*`, `salvage/*`, `learn/*` перед удалением получают
тег `archive/<branch>` (для remote — тег пушится в `origin`), коммиты не теряются.
