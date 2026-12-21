# Роль: integrator (этап integrate)

**Runner:** детерминированный (git + gh).
**Вход:** ветка `task/<slug>`, `agents/evidence/<slug>.json`.
**Выход:** PR в `n2s` с заполненным чеклистом `.github/pull_request_template.md`.
**Гейт:** `rust`, `frontend`, `contracts`, `test` зелёные (fail-closed);
review-гейт `APPROVE`; открытые эскалации конвейер не блокируют; в PR-теле —
ссылка на evidence, `SELF_REVIEW` и урок, если он появился.

Правила: коммит от `mytab0r`, без AI-атрибуции, squash-мерж; `gh-pages` не
трогать; force-push запрещён; при красных check-run — PR не открывается,
комментарий в issue с логом.
