# Design: module-registry

## 0. Принципы

- Модули compile-time: дескрипторы — статические данные в коде панели, без
  манифестов-скриптов и плагинов на роутере (как `MODULES` в
  `rust/panel/src/packages.rs:21`).
- Один источник правды на имя/пакет/путь: реестр ссылается на константы
  крейтов (`nfqws2_awg_profile::runtime::ENGINE_BIN`,
  `rust/awg-profile/src/runtime.rs:174`; парсер версии mihomo —
  `nfqws2_mihomo::Version::parse_from_output`, `rust/mihomo/src/lib.rs:52`).
- Ничего не исполняем до проверки: бинарь с неподходящим SHA256/ELF не
  подменяет рабочий файл и не запускается для пробы версии.
- Установка — только по явному действию; фоновая автоустановка не делается.

## 1. Реестр и дескриптор модуля

Новый модуль панели `rust/panel/src/modules/` (файлы: `mod.rs`, `registry.rs`,
`state.rs`, `install.rs`, `http.rs`), подключается в `rust/panel/src/main.rs`
и `rust/panel/src/http.rs:203-221` рядом с `packages`/`preflight`.

```rust
pub enum ModuleKind { Binary, Package }       // Binary — внешний бинарь; Package — опциональный пакет-модуль

pub struct Module {
    pub id: &'static str,                     // "mihomo", "n2s-awg-engine", "awgtun-cli"
    pub title: &'static str,
    pub kind: ModuleKind,
    pub binary: Option<&'static str>,         // имя бинаря для детекта
    pub paths: &'static [&'static str],       // доверенные пути (PATH + /opt/usr/bin, /opt/bin, /usr/bin, /opt/sbin)
    pub version_args: Option<&'static [&'static str]>, // напр. ["-v"] для mihomo
    pub version_parser: Option<fn(&str) -> Option<String>>,
    pub feed_package: Option<&'static str>,   // "nfqws2-strategy-mihomo"
    pub release_asset: Option<&'static str>,  // шаблон имени в GitHub Release (для движка)
    pub build_resource: Option<&'static str>, // путь/имя артефакта из ресурсов сборки (n2s-awg-engine)
    pub daemon: Option<&'static str>,         // "mihomo" — что останавливать при disable
}
```

Начальный реестр (`registry.rs::REGISTRY`):

| id | binary | feed_package | version | прочее |
|---|---|---|---|---|
| `mihomo` | `mihomo` | `nfqws2-strategy-mihomo` (`build-compact-feed.py:58`) | `mihomo -v` → `Version::parse_from_output` (`rust/mihomo/src/lib.rs:52`) | daemon `mihomo` |
| `n2s-awg-engine` | `n2s-awg-engine` | `nfqws2-strategy-awg-engine` (`build-compact-feed.py:40`) | у бинаря нет `--version` (`rust/awg-engine/src/main.rs`) → версия пакета из opkg/apk или `unknown` + sha256 файла | build_resource `n2s-awg-engine` |
| `awgtun-cli` | `awgtun-cli` | `nfqws2-strategy-awgtun` (`build-compact-feed.py:29`) | версия пакета | — |
| `trace`, `tgws` (позже) | `nfqws2-<id>` в `modules/<id>/` | `nfqws2-strategy-<id>` | версия пакета | kind `Package` |

Инварианты дескриптора (проверяются юнит-тестом `registry_is_valid`):
уникальные `id`; `Binary` имеет `binary` и хотя бы один источник
(`feed_package`/`release_asset`/`build_resource`); `feed_package` начинается
с `nfqws2-strategy-`; `paths` не содержит `..` и абсолютные пути только из
whitelist (`/opt/...`, `/usr/...`).

## 2. Детект и состояние

`state.rs::detect(module, config) -> ModuleStatus`:

```json
{
  "id": "mihomo",
  "title": "Mihomo",
  "kind": "binary",
  "installed": true,
  "version": "v1.19.36",
  "available_version": "v1.19.36",
  "sha256": "",
  "source": "feed",
  "enabled": true,
  "state": "ready",
  "error": ""
}
```

Правила:

- `installed` — файл найден в `paths` (или, для `build_resource`, в
  каталоге модулей панели `assets::module_dir()`, `rust/panel/src/assets.rs:18`)
  и исполняем; для `Package` — каталог `modules/<id>/` содержит
  `nfqws2-<id>` (как `verify_module` в `rust/panel/src/packages.rs:52`).
- `version` — проба `version_args` с таймаутом 2 с, вывод парсится
  `version_parser`; если пробы нет — версия пакета через менеджер
  (`opkg status <pkg>` / `apk info -v <pkg>`), иначе `""` и
  `state="unknown"` (бинарь есть, версия не определена). Проба выполняется
  только после `release_assets::check_elf` (`rust/panel/src/release_assets.rs:149`)
  по первым 20 байтам файла.
- `available_version` — из фида канала панели: `query_available_version`
  (`rust/panel/src/update/compact.rs:380`) переиспользуется с именем пакета
  модуля; при недоступности фида поле пустое, `error` не выставляется
  (детект не падает из-за сети).
- `source`: `feed` | `release` | `build` | `manual` (файл в PATH вне
  источников) | `""`.
- `enabled` — из `<data>/modules.json` (по умолчанию `true`, если модуль
  установлен; `false`, если явно отключён). Для `Package` — наличие пакета
  и флаг.
- `state`: `absent` | `ready` | `disabled` | `update_available` | `unknown`
  | `error`. Порядок вычисления фиксирован: `absent` → `disabled` →
  `update_available` → `ready`/`unknown`/`error`.

Кэш: детект выполняется по запросу `GET /api/modules` и `POST .../refresh`;
фонового опроса нет (экономия CPU/памяти роутера). Тяжёлые операции
(вызов `opkg`/`apk`, `--version`) — через `crate::http::blocking` /
`tokio::process` с таймаутами, как в `packages.rs:169-200`.

## 3. Хранилище состояния

`<data>/modules.json`, режим `0600`, атомарная запись (tmp + rename, как
`engine/files.rs`):

```json
{
  "mihomo": { "enabled": true, "installed_at": 1767000000, "version": "v1.19.36", "source": "feed" }
}
```

Файл — единственное место флага `enabled`; `awg.json` не трогается. При
отсутствии файла все установленные модули считаются включёнными.

## 4. Установка и обновление

Один владелец на источник:

1. **Фид** (`feed_package` задан и есть менеджер пакетов —
   `packages::find_manager`, `rust/panel/src/packages.rs:103`): установка
   `opkg install <pkg>` / `apk --update-cache add <pkg>` через
   `packages::command/execute` (`rust/panel/src/packages.rs:148,169`).
   `allowed()` (`rust/panel/src/packages.rs:43`) расширяется: разрешены
   пакеты из `REGISTRY` (не только `MODULES`). Фид канала — `feed_base_url`
   (`rust/panel/src/update/compact.rs:348`) и константы `FEED_BASE_URL`
   (`rust/panel/src/constants.rs:13`); `opkg update` выполняется перед
   установкой. Подлинность — подпись фида (как у обновления панели).
2. **Release** (`release_asset`): только для движка; переиспользуется
   `awg_profiles/install.rs` (SHA256SUMS → `release_assets::checksum` →
   загрузка с лимитом → `unpack`: проверка SHA256 архива, единственный
   файл, `check_elf`, `0o755`, `NamedTempFile::persist`). Код выносится в
   общую функцию `modules::install::from_release` без изменения поведения.
3. **Ресурсы сборки** (`build_resource`): файл в `assets::module_dir()`
   (панель `compact` кладёт артефакты сборки в каталог модулей,
   `rust/panel/src/assets.rs:18-65`); копирование во временный файл рядом с
   целевым путём, `check_elf`, `chmod 0755`, `rename`.

Порядок источников для `install/update`: фид → ресурсы сборки → release;
пользователь может явно выбрать источник в запросе
`{"source": "feed"|"build"|"release"}`, по умолчанию — первый доступный.

Обновление (`POST /api/modules/{id}/update`) доступно, когда
`available_version` новее `version` (сравнение — как `is_newer_version`,
`rust/panel/src/update/compact.rs:457`); при `state=update_available`
кнопка «Обновить» в UI.

Блокировка: `Mutex<()>` на модуль (по образцу `packages::INSTALL`,
`rust/panel/src/packages.rs:30`); параллельная установка того же модуля
возвращает ошибку «установка уже запущена».

### Безопасность и откат

- До подмены файла: проверка SHA256 (пин фида/`SHA256SUMS`/хеш ресурса) и
  `check_elf` (ELF-магия, разрядность/endian/машина под целевую
  архитектуру, `static` — как `check_elf(..., static=True)` в
  `build-compact-feed.py:313`).
- Для файловой установки: целевой путь — только из `paths`/`module_dir`,
  без следования по симлинкам за пределы доверенных каталогов; размер
  файла ≤ 64 МБ (лимит `BINARY_LIMIT` в `install.rs:17`); свободное место
  на целевом разделе проверяется до загрузки.
- Замена: `tempfile` в том же каталоге → `sync_all` → `rename` поверх;
  предыдущий файл сохраняется как `<name>.prev-<ts>` (или копируется в
  `<data>/modules/backup/`) до успешной пробы версии нового бинаря. Если
  проба версии/ELF-проверка не прошла — вернуть `.prev` на место и вернуть
  ошибку в API/UI. `modules.json` пишется только после успешной установки.
- Вывод ошибок opkg/apk/curl — последние 2–4 КБ, без секретов (URL с
  токенами не бывает: источники только фид проекта/ресурсы/GitHub Release).
- Установка в фид-пути идёт через `opkg`/`apk`: атомарность и откат — на
  стороне менеджера пакетов; панель только проверяет результат детектом
  после команды и возвращает ошибку, если бинарь не появился/не исполнился.

## 5. Включение/отключение

`POST /api/modules/{id}/enabled` с `{"enabled": bool}`:

- пишет флаг в `<data>/modules.json`;
- `mihomo`: при `false` супервизор не запускается / останавливается через
  существующий механизм жизненного цикла (`rust/mihomo/src/supervisor.rs`,
  `rust/panel/src/mihomo.rs`), при `true` — доступен запуск как раньше;
- `n2s-awg-engine` / `awgtun-cli`: отключение исключает движок из выбора —
  `Runtime::engine_for` (`rust/awg-profile/src/runtime.rs:595`) и матрица в
  `docs/contracts.md` возвращают `none`/следующий доступный движок; при
  отсутствии альтернативы AWG-профили получают явную ошибку «модуль
  отключён», а не тихий fallback;
- отключение не удаляет бинарь и не трогает конфиги пользователя;
- включение отключённого, но отсутствующего модуля возвращает
  `state=absent` с подсказкой установить.

## 6. API и UI

HTTP (`modules/http.rs`, подключается в `http.rs` и `dnsserver/http.rs`):

| Метод | Путь | Ответ |
|---|---|---|
| GET | `/api/modules` | `{ "packages": [...], "modules": [ModuleStatus...] }` — `packages` как раньше (`MissingModule.tsx:11`) |
| POST | `/api/modules/{id}/refresh` | `ModuleStatus` (только детект) |
| POST | `/api/modules/{id}/install` | `{ "ok": bool, "module": ModuleStatus, "error": "" }`; тело опционально `{"source": "..."}` |
| POST | `/api/modules/{id}/update` | то же |
| POST | `/api/modules/{id}/enabled` | `{ "enabled": bool }` → `ModuleStatus` |

Ошибки: неизвестный `id` → 404; модуль не установлен при `enabled=true` →
409 с `state=absent`; идущая установка → 409 «установка уже запущена»;
ошибка сети/фида/проверки → 200 с `ok=false` и текстом ошибки (как
`/api/awg2/install`, `rust/panel/src/awg_profiles/install.rs:121-131`) либо
4xx для валидации — выбрать один стиль и покрыть тестом.

UI: `frontend/src/features/modules/Modules.tsx` (вкладка/секция в
`System.tsx`), список карточек: название, статус, версия/доступная версия,
источник, кнопки «Установить»/«Обновить»/переключатель «Включён», состояние
загрузки на кнопке (busy), пустое состояние, ошибка с текстом, подтверждение
при отключении активного демона. Проходит `ui-checklist`.

## 7. Взаимодействие с существующим кодом

- `rust/panel/src/preflight.rs` остаётся для системных зависимостей
  (`iptables`, `dnsmasq`, `nfqws2`); модули бинарей из реестра в preflight
  не дублируются (один источник правды — реестр), preflight может
  ссылаться на `state=absent` модуля.
- `rust/panel/src/mihomo.rs::status` берёт `Binary::discover()` как раньше,
  но при `enabled=false` возвращает «модуль отключён» вместо поиска.
- `rust/panel/src/awg_profiles/install.rs` сохраняет маршрут
  `/api/awg2/install` для совместимости; внутри вызывает
  `modules::install::from_release`.

## 8. Тесты и стратегия проверки

- Юнит-тесты `rust/panel/src/modules`:
  - валидность реестра (уникальные id, допустимые пути, источники);
  - вычисление `state` для всех переходов (absent/ready/disabled/update/unknown/error);
  - парсинг версии mihomo и версии пакета; отсутствие версии → `unknown`;
  - чтение/запись `modules.json` (атомарность, 0600, отсутствие файла);
  - `allowed()` расширен пакетами реестра и по-прежнему отвергает чужие.
- Тесты установки (фикстуры, без сети): SHA256 mismatch, не-ELF, архив с
  лишним файлом, успешная подмена и откат при провале пробы версии;
  для фид-пути — подмена `packages::command` фейковым менеджером (как
  тесты `packages.rs`).
- Скриптовый тест `scripts/test-compact-feed.py` или новый
  `scripts/test_module_registry.py`: каждый `feed_package` из реестра
  присутствует в `build-compact-feed.py` (читается из исходника/списка),
  каждый пин SHA256 непустой для поддерживаемых архитектур или явно
  помечен как неподдерживаемый (armv7 mihomo).
- Фронтенд: `npm --prefix frontend test -- --run` для `Modules.tsx`
  (loading/empty/error, busy, переключатель) + `ui-checklist` в реальном
  браузере (или явный gap, если браузера нет в среде — как в mihomo-rust
  §4.2.2).
- Гейт: `scripts/agent/check.sh --fast` перед коммитом, полный
  `scripts/agent/check.sh` перед PR; red→green через
  `scripts/agent/red_green.sh` для новых тестов.
- Живой стенд (Proxmox/qemu, не живой Keenetic): установка `mihomo` из
  фида dev и проверка `mihomo -v`; установка на Keenetic — только по
  отдельной команде владельца, вне задач этого плана.

## 9. Что НЕ делается

- Удаление модулей/бинарей, свои плагины и скрипты.
- Автоустановка в фоне без действия пользователя.
- Изменение формата `awg.json`, маршрутизации и конфигов mihomo.
- Новый крейт в workspace.
