# Change: release-policy — каналы dev/stable и версии X.Y.Z

## Зачем

Сейчас одна сборка публикуется в root/stable/dev, теги ставятся руками, latest —
EA-версия с суффиксом `+rustNN`, а `main` не защищён CI. Нужны каналы как у
продукта: `main` — stable, `n2s` — dev, версии `X.Y.Z`, релиз делает роль
release-manager по релизному плану.

## Что меняется

- `VERSION`, `scripts/agent/release.py`, роль `agents/roles/release-manager.md`.
- `.github/workflows/rust-release.yml`: push-триггеры по веткам, dev/stable
  публикация, тег только из main, immutability check.
- `scripts/publish-rust-feed.sh <version> <channel>`, `scripts/build-rust-compact.sh`
  и `scripts/release-notes.sh` принимают `N2S_CHANNEL=dev|stable`.
- `packaging/install.sh`/`update.sh`: `N2S_CHANNEL`, миграция root-фида.
- `.github/dependabot.yml`: `target-branch: n2s`, gomod убран.
- `docs/release-policy.md`, C22 в `docs/contracts.md`, ADR 0006.

## Рассмотренные варианты

См. `design.md` и `agents/memory/decisions/0006-release-channels.md`: `-dev.N`
отклонён (opkg: dev > stable), `~dev.N` отклонён (не semver, ломает парсеры),
version-bump на интеграцию принят.
