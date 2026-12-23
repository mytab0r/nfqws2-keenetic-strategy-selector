# ADR 0006: Каналы dev/stable и версии X.Y.Z

## Контекст

`rust-release.yml` запускался по тегам `v*`, `publish-rust-feed.sh` клал одну сборку в
root, `stable/` и `dev/` одновременно, `releases/latest` указывал на EA-версию
`2.0.0-ea-1+rust51`, версии содержали `ea-1+rustNN`. `main` отстал от `n2s` и не имел
CI/automerge workflow. Владелец утвердил каналы dev/stable и короткую нумерацию.

## Рассмотренные варианты

- **Dev-суффикс `X.Y.Z-dev.N`** (SemVer prerelease) — отклонён: на живом Keenetic
  `opkg compare-versions 2.0.1-dev.42 '>' 2.0.1` истинно (opkg трактует `-dev.N` как
  ревизию, dev считается выше stable).
- **`X.Y.Z~dev.N`** (как Debian tilde) — отклонён: на роутере сортирует ниже release,
  но не валиден в strict semver, ломает парсеры панели (`semver::Version`) и
  OpenWrt-парсер, где `-` отделяет ревизию.
- **Только stable-теги, dev без версии** — отклонён: opkg не сможет обновлять
  dev-панель (версия не растёт).
- **Version-bump на интеграцию (принято)**: plain `X.Y.Z` в `VERSION`; push в `n2s`
  собирает dev и инкрементит patch; stable-релиз поднимает версию в PR в `main`, тег
  ставит CI.

## Решение

- Ветка = канал. `n2s` → `gh-pages/dev/`, без тега; `main` → `gh-pages/stable/` +
  `root/` (алиас), тег `vX.Y.Z`, GitHub Release Latest.
- Dev и stable используют один формат `X.Y.Z`; dev-сборка принимает
  `## [Unreleased]` в CHANGELOG (`N2S_CHANNEL=dev`).
- `scripts/agent/release.py`: `version`, `bump-push`, `release`, `sync`; роль
  `agents/roles/release-manager.md`; `docs/release-policy.md`; контракт C22.
- `install.sh`/`update.sh` принимают `N2S_CHANNEL=dev|stable` и мигрируют root-фид.
- Единая concurrency-группа `rust-feed` для gh-pages + retry pull-rebase-push.
- Под `main` нет CI/automerge/release workflow: первый PR `n2s→main` — ручной
  bootstrap владельцем, далее автомерж.
- Dependabot на `target-branch: n2s`; gomod убран (legacy Go read-only).

## Последствия

- `root/` фид не ломает старые установки; миграция в `stable/` при следующем install.
- Версии растут быстрее (patch на каждый push в `n2s`), зато нет prerelease-суффиксов
  и проблем сортировки opkg/apk/semver.
- Защищённые пути (`docs/`, `scripts/agent/`, `.github/workflows/`) изменены главной
  сессией в рамках мандата владельца на это решение.
