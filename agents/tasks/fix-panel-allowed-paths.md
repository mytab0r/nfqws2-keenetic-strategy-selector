# Задача fix-panel-allowed-paths

- **Находка:** openspec.next.bug-reporting.2-3 (пакет задачи, прогон #133)
- **Роль:** implementer
- **Ветка:** task/fix-panel-allowed-paths (от n2s)
- **Severity:** warn
- **Оценка:** S

## Что сделать (Definition of Done)

- [x] Тест на allowed_paths для `openspec.next.bug-reporting.2-3` падает на базе
- [x] Фикс: `TASK_EXTRA_PATHS` в `scripts/agent/task_packet.py`
- [x] `scripts/agent/check.sh --fast` зелёный

## Границы

- **allowed_paths:** `scripts/agent/, agents/evidence/, agents/tasks/, CHANGELOG.md`
- **запрещено:** `cmd/`, `internal/`, `*.go`, `dist/`, `target/`, `*.ipk`, данные роутера
