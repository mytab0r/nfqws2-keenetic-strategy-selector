# ADR 0008: API применения конфига mihomo (`POST /api/mihomo/apply`)

- **Статус:** принято (2026-12-24)
- **Контекст:** пункт 2.2 change `mihomo-rust` требует валидацию
  `mihomo -t -f`, атомарную замену `config.yaml`, reload через control API,
  откат и явную ошибку в UI. Вкладки mihomo (задача 4.2) ещё нет, а
  `design.md` §1 перечисляет только `GET /api/mihomo/status`. `design.md`
  менять нельзя без раздела «Рассмотренные варианты» (C20), поэтому контракт
  endpoint зафиксирован здесь.

## Рассмотренные варианты

- **Новый endpoint `POST /api/mihomo/apply`** — принято: UI сможет показать
  текст ошибки (`{error}`), 4.2 переиспользует этот же вызов.
- **Только библиотечный `apply_config` без API** — отклонено: «явная ошибка
  в UI» некуда вывести до 4.2.
- **Передавать `controller` и путь бинарника в теле запроса** — отклонено:
  контроллер уже хранится в receipt супервизора (`<data>/mihomo/receipt.json`),
  бинарник ищется `Binary::discover()` как в `status`.

## Решение

1. `nfqws2_mihomo::apply_config(binary, data_dir, controller, state)`:
   пишет `<data>/mihomo/config.yaml.tmp` (0600) → `mihomo -t -f tmp` (rc≠0:
   удалить tmp, `ApplyError::Validation` с хвостом stderr/stdout после маски
   `password/secret/uuid/token/private-key/authorization`) → `rename`
   `config.yaml`→`config.yaml.prev`, `tmp`→`config.yaml` → `ControlClient::reload`
   (`PUT /configs?force=true`, тело `{"path": ...}`). Отказ reload: удалить
   новый файл, вернуть `.prev` на место, best-effort reload старого,
   `ApplyError::Reload`.
2. `POST /api/mihomo/apply` принимает `MihomoState`; бинарник — `Binary::discover()`
   (нет → 404), controller — из `<data>/mihomo/receipt.json` (нет → 400),
   `Validation` → 400, `Reload`/IO → 500, успех → `{ok:true,path,prev}`.
3. `mihomo_status` читает receipt по тому же пути `<data>/mihomo/receipt.json`
   (раньше `store.read_runtime("mihomo/receipt.json")` всегда падал на
   `valid_name`, т.к. имя содержит `/`).
