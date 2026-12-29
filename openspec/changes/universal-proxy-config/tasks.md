# Tasks: universal-proxy-config

- [x] 1.1.1 Канонический документ MihomoState + storage в `<data>/mihomo/config.yaml` (0600), атомарная запись, без секретов в логах.
      Проверка: unit-тесты API и отсутствия секретов в логах.
- [x] 1.1.2 API чтения/замены/экспорта: `GET /api/mihomo/config`, `POST /api/mihomo/config`, `GET /api/mihomo/export` с атомарной записью.
      Проверка: unit-тесты API и отсутствия секретов в логах.
- [x] 1.2.1 Безопасный разбор Mihomo/Clash YAML/JSON (лимит размера и глубины, без алиасов) и импорт полного документа.
      Проверка: тесты валидного/битого YAML и `mihomo -t`.
      Сделано: `rust/mihomo/src/convert/mod.rs` (лимит 2 MiB, глубина 32, алиасы/анкоры запрещены), `POST /api/mihomo/import` (разбор → валидация `mihomo -t` → атомарная запись, предпросмотр имён/типов без секретов); тесты `convert::tests` (11) и `mihomo::tests::mihomo_import_*` (валидный YAML, битый YAML, алиас).
- [x] 1.3.1 WG/AWG `.conf` и `wg://`/`wireguard://`/`awg://` → `type: wireguard` с `amnezia-wg-option`; проверка версий AWG 1/2/3/3.1 и ошибок неподдерживаемых полей.
      Проверка: unit-тесты wg_conf (14) + wg_uri (12), red_green подтверждён (evidence). `mihomo -t` отложен — бинарник mihomo не установлен в окружении.
- [x] 1.4.1 URI-ссылки Shadowrocket (vless, trojan, ss, hysteria2, mieru), OpenVPN `.ovpn` и TrustTunnel `.vpn`/ссылка.
      Проверка: позитивные/негативные фикстуры, секреты не в ошибках.
      Сделано: `rust/mihomo/src/convert/{vless_uri,trojan_uri,ss_uri,hysteria2_uri,mieru_uri,ovpn,trusttunnel}.rs` — парсеры с белыми списками параметров, лимитами размера и защитой секретов в тексте ошибок; 47 unit-тестов (позитивные и негативные фикстуры для каждого формата).
- [x] 1.5.1 ZIP-импорт с лимитами файлов/размера и объединение узлов из нескольких файлов; политика конфликтов имён.
      Проверка: тесты merge, дублей, zip-бомбы.
      Сделано: `rust/mihomo/src/convert/zip.rs` (parse_zip с лимитами файлов/размера, merge_proxies с суффиксом ` #N` и дедупом), ZIP-детект в POST /api/mihomo/import + тесты (merge, конфликт, дубль, zip-бомба).
- [x] 1.6.1 Подключить импорт/экспорт к UI mihomo (в рамках `mihomo-rust` 4.2): предпросмотр имён/типов без секретов, выбор файлов/архива/ссылки, конфликт имён, скачивание YAML.
      Проверка: браузерная проверка и UI-тесты.
      Сделано: фронтенд `frontend/src/features/mihomo/Index.tsx` — кнопки импорт/экспорт на вкладке, модалка импорта с предпросмотром имён/типов узлов, дедуп конфликтов через суффикс ` #N`, скачивание YAML через `GET /api/mihomo/export`; тест `MihomoContent shows import and export actions when running` (падает на базе, зелёный после фикса).
- [x] 1.6.2 Пройти `ui-checklist` для импорта/экспорта mihomo.
- [x] 1.7 Обновить `mihomo-rust` / `CHANGELOG.md` и прогнать `scripts/agent/check.sh` после реализации.

## Открытые вопросы

      1.8 Проверить поддержку `amnezia-wg-option` в той версии mihomo, которая
      пойдёт в пакет `n2s-compact`; при отсутствии — явная ошибка импорта и
      оставить AWG в `awg-profile`.
