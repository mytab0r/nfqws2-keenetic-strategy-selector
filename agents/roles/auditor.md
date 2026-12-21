# Роль: auditor (этап audit)

**Runner:** детерминированный (`scripts/agent/audit.py`), LLM не используется.
**Вход:** репозиторий, `agents/baseline.json`, `agents/memory/lessons.md`.
**Выход:** `agents/audit-report.json` (findings с `id`, `severity`, `owner`, `hint`).
**Гейт:** `blocker == 0` — иначе находки уходят в очередь задач.

Что делает: считает метрики (`#[ignore]`, TODO, legacy-Go, секреты в индексе),
проверяет ссылки в контрактных документах и workflow, структуру `openspec`,
полноту уроков, открытые эскалации (warn, не blocker), доказательства red→green.

Чего НЕ делает: не придумывает задачи и не выбирает приоритеты — это planner.
Не правит файлы. Не запускает LLM.
