# Tasks: release-policy

- [x] 1.1 `VERSION`, `scripts/agent/release.py` (version/bump-push/release/sync)
- [x] 1.2 тесты `scripts/agent/tests/test_release.py`
- [x] 1.3 `publish-rust-feed.sh`, `build-rust-compact.sh`, `release-notes.sh` — каналы
- [x] 2.1 `rust-release.yml`: push n2s/main, канал, immutability, тег/release
- [x] 2.2 `install.sh`/`update.sh`: `N2S_CHANNEL`, миграция root-фида
- [x] 2.3 `dependabot.yml`: `target-branch: n2s`
- [x] 3.1 `docs/release-policy.md`, C22, ADR 0006, роль `release-manager`
