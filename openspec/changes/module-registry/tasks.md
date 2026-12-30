# Tasks: module-registry

Один пункт = одна задача для агента (одно issue). Проверка в каждом пункте
обязательна; живые устройства (Keenetic) в основные задачи не входят.

## 1. Минимальный вертикальный срез: реестр + модуль `mihomo`

- [x] 1.1 Создать модуль `rust/panel/src/modules/` с реестром дескрипторов
      (`Module`, `ModuleKind`, `REGISTRY` с `mihomo`), подключить в
      `main.rs`/`http.rs`; расширить `packages::allowed()` пакетами реестра.
      Проверка: `cargo test --locked -p nfqws2-strategy modules::` —
      валидность реестра (уникальные id, whitelist путей, источник),
      `allowed()` принимает `nfqws2-strategy-mihomo` и отвергает чужие.
- [ ] 1.2 Детект статуса модуля: поиск бинаря в `paths`, `check_elf`,
      проба версии через `nfqws2_mihomo::Version::parse_from_output`
      (`rust/mihomo/src/lib.rs:52`), версия пакета через opkg/apk, состояние
      `absent|ready|disabled|update_available|unknown|error`.
      Проверка: юнит-тесты переходов состояний, парсинга версии и
      отсутствия версии (`unknown`), отсутствия бинаря (`absent`).
- [ ] 1.3 Хранилище `<data>/modules.json` (флаг `enabled`, 0600, атомарная
      запись через tmp+rename) и `GET /api/modules` с полем `modules`
      (ключ `packages` сохранён для `MissingModule.tsx`).
      Проверка: юнит-тесты чтения/записи/отсутствующего файла;
      `cargo test --locked -p nfqws2-strategy modules::`; ручная проверка
      ответа `GET /api/modules` на стенде (или интеграционный тест роутера).
- [ ] 1.4 Установка `mihomo` из фида: `POST /api/modules/mihomo/install`
      через `packages::find_manager`/`execute` с `opkg update`/apk,
      расширение фида канала панели (`feed_base_url`), блокировка
      `Mutex` на модуль, явная ошибка при недоступном фиде; после команды —
      повторный детект.
      Проверка: юнит-тесты с фейковым менеджером пакетов (успех/ошибка/
      параллельный вызов → 409); `scripts/agent/check.sh --fast`.
- [ ] 1.5 `POST /api/modules/{id}/enabled`: запись флага в `modules.json`,
      отключение mihomo не запускает супервизор (`rust/panel/src/mihomo.rs`,
      `rust/mihomo/src/supervisor.rs`), `status` при `enabled=false`
      возвращает «модуль отключён», включение без бинаря → `state=absent`.
      Проверка: юнит-тесты статуса при обоих значениях флага; существующие
      тесты mihomo зелёные (`cargo test --locked -p nfqws2-mihomo -p nfqws2-strategy`).
- [ ] 1.6 UI-секция «Модули» (`frontend/src/features/modules/Modules.tsx`,
      подключение в `System.tsx`): карточка mihomo — статус, версия,
      кнопки «Установить»/«Обновить», переключатель «Включён», busy на
      кнопке, loading/empty/error.
      Проверка: `npm --prefix frontend test -- --run`; пройденный
      `ui-checklist` с evidence (375/768/1280, клавиатура).

## 2. Безопасная файловая установка и обновление

- [ ] 2.1 Общий путь установки из ресурсов сборки и GitHub Release:
      вынести `awg_profiles/install.rs::unpack` в
      `modules::install` (SHA256 архива/файла, единственный файл, `check_elf`
      с `static`, лимит 64 МБ, `NamedTempFile::persist`), подключить
      `POST /api/modules/{id}/install` с выбором источника
      `feed|build|release` (по умолчанию первый доступный).
      Проверка: юнит-тесты на фикстурах — SHA256 mismatch, не-ELF, лишний
      файл в архиве, успешная подмена; старые тесты
      `awg_profiles/install.rs` зелёные.
- [ ] 2.2 Откат при ошибке: сохранять предыдущий бинарь (`*.prev-<ts>`),
      проверять ELF/пробу версии нового файла до фиксации в `modules.json`,
      при провале возвращать `.prev` и отдавать ошибку; проверка свободного
      места до загрузки.
      Проверка: юнит-тест «новая проба версии падает → старый файл
      восстановлен, `modules.json` не изменён»; тест нехватки места.
- [ ] 2.3 `POST /api/modules/{id}/update`: сравнение `available_version`
      с установленной версией (`is_newer_version` из
      `update/compact.rs`), доступность только при
      `state=update_available`, повторный детект после обновления.
      Проверка: юнит-тесты версий (новее/равно/старше/невалидная) и
      endpoint-тест с фейковым источником.

## 3. Остальные модули реестра

- [ ] 3.1 Модули `n2s-awg-engine` и `awgtun-cli` в реестре: детект
      (бинарь/пакет, версия пакета при отсутствии `--version`, иначе
      `unknown` + sha256), установка из фида/ресурсов сборки/release,
      отключение исключает движок из `Runtime::engine_for`
      (`rust/awg-profile/src/runtime.rs:595`) с явной ошибкой при
      отсутствии альтернативы.
      Проверка: юнит-тесты детекта/состояний и `engine_for` с отключённым
      движком; `cargo test --locked -p nfqws2-awg-profile`.
- [ ] 3.2 Модули опциональных пакетов (`nfqws2-strategy-trace|tgws|geo`
      и т.п.): kind `Package`, детект по `modules/<id>/nfqws2-<id>` (как
      `verify_module` в `rust/panel/src/packages.rs:52`), установка из фида,
      включение/отключение; `preflight` не дублирует их статус, а
      ссылается на реестр.
      Проверка: юнит-тесты `verify_module`-подобной проверки и статуса
      `Package`; тесты preflight зелёные.
- [ ] 3.3 Тест согласованности реестра и сборки фида: каждый
      `feed_package` из `REGISTRY` присутствует в
      `scripts/build-compact-feed.py`, а пин SHA256 непустой для
      поддерживаемых архитектур (armv7 mihomo помечен как неподдерживаемый).
      Проверка: новый тест `scripts/test_module_registry.py` (или кейс в
      `scripts/test-compact-feed.py`) + `python3 -m unittest`.

## 4. UI, дизайн и документация

- [ ] 4.1 Расширить UI «Модули» на все модули реестра: группировка
      бинари/пакеты, кнопка «Обновить» только при
      `update_available`, подтверждение отключения активного демона,
      обработка 409 «установка уже запущена» и ошибок установки.
      Проверка: `npm --prefix frontend test -- --run`; `ui-checklist` с
      evidence.
- [ ] 4.2 Обновить живой дизайн и документацию в том же PR: раздел реестра
      модулей в `openspec/design/architecture.md`, формат
      `<data>/modules.json` в `openspec/design/data-model.md`, пути/тесты в
      `openspec/design/map.md`, запись в `CHANGELOG.md` о новом API и файле
      состояния.
      Проверка: `scripts/agent/check.sh` (полный, включая hygiene C12/C13/C20).
- [ ] 4.3 Проверка на стенде Proxmox/qemu (не живой Keenetic): установка
      `mihomo` из dev-фида, `mihomo -v` после установки, отключение и
      включение модуля, обновление при более новой версии фида; результат —
      evidence в `agents/evidence/`.
      Проверка: лог команд и вывод `mihomo -v` + `GET /api/modules` в
      evidence; `scripts/agent/check.sh --fast` зелёный.
