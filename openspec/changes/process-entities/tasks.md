# Tasks: process-entities

- [x] 1.1 Модель сущностей, таксономия, docs/process-model.md, C23, ADR 0007
- [x] 1.2 sync_entities.py: парсер spec, идемпотентный sync, managed-блок, тесты
- [x] 1.3 Таксономия для находок аудита (queue_issue.py)
- [x] 1.4 thread_id в outcomes.jsonl; timeline в STATE
- [x] 1.5 workflow entities.yml (push n2s по openspec + dispatch)
- [x] 1.6 PROJECT.md §11 принципы + ссылка из AGENTS.md
- [ ] 2.1 Projects v2 поля/связи (status, priority, severity, epic/story, dependsOn)
      — после выдачи scope `project` и `N2S_PROJECT_NUMBER` (E-process-entities)
- [ ] 2.2 CI-падение → issue `type:bug` с дедупом по fingerprint (issue-triage)
- [ ] 2.3 `type:bug` P0/P1 без epic → `needs:epic` (workflow/audit)
