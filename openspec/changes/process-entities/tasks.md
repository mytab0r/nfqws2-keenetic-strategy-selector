# Tasks: process-entities

- [x] 1.1 Модель сущностей, таксономия, docs/process-model.md, C23, ADR 0007
- [x] 1.2 sync_entities.py: парсер spec, идемпотентный sync, managed-блок, тесты
- [x] 1.3 Таксономия для находок аудита (queue_issue.py)
- [x] 1.4 thread_id в outcomes.jsonl; timeline в STATE
- [x] 1.5 workflow entities.yml (push n2s по openspec + dispatch)
- [x] 1.6 PROJECT.md §11 принципы + ссылка из AGENTS.md
- [ ] 2.1 Projects v2 поля/связи (status, priority, severity, epic/story, dependsOn)
      — после выдачи scope `project` и `N2S_PROJECT_NUMBER` (E-process-entities)
- [ ] 2.2.1 CI-падение → issue `type:bug` с дедупом по fingerprint (issue-triage):
      детект падения, отпечаток, создание/обновление issue.
      Проверка: тесты fingerprint и дедупа (мок GitHub API).
- [ ] 2.2.2 Проводка созданных issue через `queue_issue.py` и метка `agent:queue`.
      Проверка: `python3 scripts/agent/queue_issue.py --dry-run` + метка `agent:queue`.
- [ ] 2.3.1 Аудит issue: `type:bug` P0/P1 без epic → метка `needs:epic`
      (workflow/audit).
      Проверка: реализация проверки в `scripts/agent/audit.py`/`sync_entities.py`;
      `python3 -m unittest scripts/agent/tests -q`.
- [ ] 2.3.2 Тесты обнаружения и маркировки `needs:epic` в
      `scripts/agent/tests/test_pipeline.py`.
      Проверка: `python3 -m unittest scripts/agent/tests/test_pipeline.py -q`.
