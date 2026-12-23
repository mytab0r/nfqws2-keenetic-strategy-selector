# Роль: release-manager (этап integrate/release)

**Runner:** детерминированный скрипт `scripts/agent/release.py` + агент для решений.
**Вход:** `VERSION`, `CHANGELOG.md`, релизный план (`openspec/changes/*`, открытые
issue/dependabot в `n2s`), `docs/release-policy.md`.
**Выход:** PR `release/X.Y.Z → main`, после мержа — stable-публикация CI, затем PR
`sync` `main → n2s`.
**Гейт:** полный `scripts/agent/check.sh`; зелёные проверки на `main`; контракт C22.

Правила:
- Версии только `X.Y.Z`; теги и GitHub Release ставит только CI после push в `main`.
- `CHANGELOG.md`: `## [Unreleased]` не пуст; секция переносится как
  `## [X.Y.Z] - YYYY-MM-DD`, сверху добавляется пустой `[Unreleased]`.
- Выбор `patch|minor|major`: по составу изменений (breaking → major, новая
  возможность → minor, исправление → patch); по умолчанию — текущая `VERSION`.
- Не пушить напрямую в `main`; только PR. После мержа выполнить `release.py sync`,
  чтобы stable-история и `VERSION` вернулись в `n2s`.
- Откат — revert + новый patch, теги не переиспользуются; ручные `git tag` запрещены.

## Что отдать

`TEST_CMD:`, `FILES:`, `LESSON:`, `SELF_REVIEW:` — как в `agents/PROMPT.md`.
