# Runbook: секреты в git (инцидент 2026-12-20)

## Что произошло

Публичный репозиторий `mytab0r/nfqws2-keenetic-strategy-selector` содержит в
отслеживаемых файлах данные панели с живого роутера:

| Файл | Что внутри |
|---|---|
| `awg.json`, `awg2.json`, `awg3.json` | профили AWG: `private_key`, `preshared_key`, `header_protection_key` |
| `store0.json`, `store1.json`, `store0.json.raw`, `store1.json.raw`, `store1_raw.json` | слепки хранилища панели |
| `test-config.json`, `bad_rules.json`, `restore_rules.json` | тестовые/рабочие конфиги |
| `start_panel.py`, `start_panel_final.py`, `test_panel.py` | dev-скрипты запуска |
| `geo_names.txt`, `.source-checksums.json`, `rustc-ice-*.txt` | вспомогательный мусор |

Файлы попали в коммит `df39247 up-to-date rust source` и присутствуют в
`origin/n2s`, то есть доступны снаружи. Приватные ключи — 11 значений в каждом
из `awg*.json` (в `awg.json`/`awg2.json`/`awg3.json` одинаковый набор).

Обнаружено: 2026-12-20, проверка контракта C16 (`scripts/agent/hygiene.py`).

## Порядок действий (важен порядок!)

1. **Ротация ключей — первым делом.** Пока ключи действительны, чистка истории
   бесполезна: они уже скопированы. Перевыпустить:
   - пары ключей профилей AWG (новые `private_key`/`public_key`, новые
     `preshared_key`) на роутере и у провайдеров;
   - `header_protection_key` (обфускация);
   - ключи Cloudflare WARP, если они были в дампе.
   Правка данных на роутере — по правилам AGENTS.md §7: бэкап рядом,
   пользовательские настройки не терять.
2. **Убрать файлы из индекса** (не из истории — это шаг 3):
   `git rm --cached awg.json awg2.json awg3.json store0.json store0.json.raw \
     store1.json store1.json.raw store1_raw.json test-config.json bad_rules.json \
     restore_rules.json geo_names.txt .source-checksums.json start_panel.py \
     start_panel_final.py start_panel.sh test_panel.py rustc-ice-*.txt`
   и добавить их в `.gitignore` — тогда контракт C16 станет зелёным.
3. **Чистка истории** (после ротации, отдельным решением владельца):
   ```sh
   pipx install git-filter-repo
   git filter-repo --invert-paths --path awg.json --path awg2.json --path awg3.json \
     --path store0.json --path store0.json.raw --path store1.json --path store1.json.raw \
     --path store1_raw.json --path test-config.json --path bad_rules.json \
     --path restore_rules.json
   git push --force-with-lease origin n2s
   ```
   Требует `git push --force` (обычно запрещён правилами, здесь — исключение по
   решению владельца) и перезаписи всех клонов/PR.
4. **Проверить, что в новых коммитах секретов нет**: `scripts/agent/check.sh --fast`
   (контракт C1), а в GitHub — secret scanning / `alerts.yml`.

## Что уже сделано в репозитории

- `scripts/agent/hygiene.py`: скан секретов в добавляемых строках (C1) и
  предупреждение о всех отслеживаемых данных роутера (C16).
- `.githooks/pre-commit`: не даёт закоммитить секрет и правку legacy-Go.
- `.github/workflows/agent-guard.yml`: те же проверки на PR.

## Что делать агенту, если нашёл секрет

1. Ничего не выводить в чат, лог, issue или коммит.
2. Сообщить владельцу: путь, имя поля, тип секрета (без значения).
3. Провести по этому runbook, не выполняя шаги 1 и 3 самостоятельно —
   это действия владельца.
