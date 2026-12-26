# Design: bug-reporting

## Рассмотренные варианты

| Вариант | Решение |
|---|---|
| Токен GitHub в панели | отклонён (секрет на устройстве) |
| Свой сервер | отклонён (есть Cloudflare free) |
| Cloudflare Worker + fingerprint | принят |

## Поток

Панель (rust/panel, compact) → локальный экран предпросмотра → POST JSON на Worker
(URL задаётся настройкой, пусто = выключено) → Worker: лимит по transient hash(IP)
и глобальная квота, проверка полей allowlist, fingerprint sha256(subsystem+signature)
→ `listForRepo`/поиск открытых issue с marker → создано/комментарий → метки
`type:bug`, `priority:<P>`, `severity:*` (`blocker→P1`, `major→P2`, `minor→P3`).

## Приватность и безопасность

- JSON только из allowlist полей; свободный текст — по явному согласию, с предпросмотром.
- Запрещены: ключи, `awg.json`, конфиги, домены пользователей, IP, полные логи.
- В Worker — GitHub PAT fine-grained (issues: write только этот репо), в secret;
  ротация раз в N месяцев; при компрометации — отзыв и перевыпуск.
- IP не хранится: только эфемерный hash с солью на окно времени для rate limit.
- Офлайн-очередь в локальном каталоге, лимит записей; без согласия не отправляется.

## Worker (задача 2.1)

- Код: `scripts/agent/bug_report_worker/worker.js` (`wrangler.toml` рядом), тесты —
  `scripts/agent/tests/test_bug_report_worker.py` (node-харнесс с фейковыми fetch/KV).
- Вход — `POST` JSON только из allowlist полей: `subsystem`, `signature`, `version`,
  `platform`, `severity` (`blocker|major|minor`, по умолчанию `major`), `comment`
  (только с `consent=true`), `consent`; тело ≤ 16 КБ, лишние поля → 400.
- Приватность: секретоподобное содержимое (PEM, JSON-ключи, PAT-подобные токены,
  `Bearer …`) отклоняется 400; в `signature`/`comment`/`version`/`platform`
  URL, IP и домены заменяются на `[url]`/`[ip]`/`[domain]` до отправки в GitHub.
- Fingerprint = `sha256("<subsystem>\n<normalize(signature)>")` — та же формула и
  маркер `<!-- n2s-fingerprint: … -->`, что у `issue-triage.yml`/`ci_failure.py`.
- Дедуп по всем состояниям: список issue не прочитан → 502 без создания;
  открытая дублирующая issue получает комментарий, закрытая — комментарий и reopen.
  Issues создаются с метками `type:bug`, `priority:<P>`, `severity:*` (`blocker→P1`, `major→P2`, `minor→P3`).
- Лимиты в KV (`RATE_KV`): per-IP 5/час по `sha256(salt\nIP\nокно)` (сырой IP и
  значения полей не хранятся) и общая квота 50/сутки; окна — по `Date.now()`,
  TTL у ключей; ошибка KV → 503 fail-closed. Ошибка GitHub → 502 без утечки PAT.
- `GITHUB_TOKEN` — только secret (`wrangler secret put GITHUB_TOKEN`, fine-grained
  PAT `issues: write` этого репо); в `wrangler.toml` только `GITHUB_REPO` var.
  Деплой выполняет владелец: `wrangler kv namespace create RATE_KV`, вписать id,
  `wrangler secret put GITHUB_TOKEN`, `wrangler deploy`.
- `shortcut:` лимит в KV не атомарен между изолятами (приблизительный счётчик);
  при спаме — Durable Object. Список issue читается первой страницей (100);
  при росте числа багов — пагинация.
