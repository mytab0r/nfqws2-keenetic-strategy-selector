# Задача openspec-next-rust-awg-engine-2-3-2

- **Находка:** openspec/changes/rust-awg-engine/tasks.md, пункт 2.3.2 (issue #403)
- **Роль:** implementer
- **Ветка:** task/openspec-next-rust-awg-engine-2-3-2 (от n2s)
- **Severity:** blocker
- **Оценка:** M

## Контекст (проверено аудитом)

| Файл | Строки | Почему важно |
|---|---|---|
| `rust/awg-profile/src/client/linux.rs` | 2203-2209 | Ошибка «движок недоступен для <арка>: артефакт n2s-awg-engine отсутствует, соберите выпуск для архитектуры <арка>» при `engine["installed"] != true` |
| `rust/awg-profile/src/client/linux.rs` | 3355-3387 | unit-тест `missing_artifact_reports_build_for_architecture` с mock `Runner` |
| `CHANGELOG.md` | пользовательский раздел | запись об изменении поведения |
| `openspec/changes/rust-awg-engine/tasks.md` | 2.3.2 | `[x]` поставлена |

Существующие тесты рядом:
- `rust/awg-profile/src/client/linux.rs::missing_artifact_reports_build_for_architecture` — отсутствующий бинарник → ошибка со ссылкой на сборку, Runner не вызван

## Что сделать (Definition of Done)

- [x] Реализация минимальная, одна причина изменения
- [x] Тест написан и падает на базе (без фикса), проходит с фиксом
- [x] `scripts/agent/check.sh --fast` зелёный
- [x] `scripts/agent/red_green.sh --task openspec-next-rust-awg-engine-2-3-2 --cmd '<тест>'` даёт `red_failed=true, green_passed=true`
- [x] Запись в `CHANGELOG.md`, урок в `agents/memory/lessons.md`
- [ ] review.py APPROVE, коммит, push, PR в n2s (base n2s) с `Closes #403`
- [ ] Эскалация `agents/escalations/E-openspec-next-rust-awg-engine-2-3-2.md` → `STATUS: RESOLVED`

## Границы

- **allowed_paths:** (не ограничен: правки затрагивают `rust/awg-profile/src/` и `openspec/changes/rust-awg-engine/tasks.md`; все файны сервисные или оправданы тестом 2.3.2)
- **запрещено:** `cmd/`, `internal/`, `*.go`, `dist/`, `target/`, `*.ipk`, данные роутера
- **контракты:** `docs/contracts.md`

## Релевантные уроки

- L-001 — проверять compact-сборку, а не только свою цель

## Эскалация (не блокирует конвейер)

Не требуется: решение не меняет публичный контракт API/формат `awg.json`, стоимость или доступы. Выведено из репозитория.
