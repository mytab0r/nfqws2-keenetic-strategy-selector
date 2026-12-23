# Design: release-policy

## Рассмотренные варианты

| Вариант | Почему отклонён/принят |
|---|---|
| `-dev.N` (semver prerelease) | opkg на Keenetic сортирует `2.0.1-dev.42 > 2.0.1` — dev выше stable |
| `~dev.N` | сортирует ниже release, но не semver и ломает парсеры |
| version-bump на интеграцию | принят: plain `X.Y.Z`, нет проблем сортировки |
| отдельные версии dev/stable без суффикса | принят как следствие: stable = `X.Y.Z` из PR, dev = `X.Y.Z` +patch |

## Поток

`n2s` push → сборка dev с VERSION → publish `dev/` → bump patch push
(`[skip-version]`). Релиз: `release.py release` → полный гейт → ветка
`release/X.Y.Z` → PR в `main` → CI+automerge (после bootstrap) → push main →
immutability check → сборка stable → `stable/`+`root/` → тег `vX.Y.Z` → GitHub
Release. `release.py sync` → PR `main → n2s` с разрешением CHANGELOG.
