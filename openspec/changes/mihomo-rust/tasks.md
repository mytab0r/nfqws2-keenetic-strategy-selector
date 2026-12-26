# Tasks: mihomo-rust

## 1. Обнаружение и статус

- [x] 1.1 Rust-модуль `mihomo`: поиск бинарника (`mihomo`, затем `mihomo-rs`),
      версия, проверка запущенного процесса и control API. Явная ошибка
      «mihomo не найден», без тихого пропуска.
      Проверка: unit-тесты парсинга `mihomo -v` и ответа `/version`.
- [x] 1.2 Статус mihomo в API панели (running/version/controller/ошибка),
      без секретов.

## 2. Конфиг и управление процессом

- [x] 2.1 Генератор `config.yaml` из состояния панели (proxies,
      proxy-groups, rules, dns, tun), детерминированный порядок ключей.
- [x] 2.2 Валидация `mihomo -t -f` и атомарная замена файла; reload через
      control API, при отказе — откат и явная ошибка в UI.
- [x] 2.3 Супервизор процесса (foreground, restart с backoff, лог в файл),
      receipt для восстановления после перезагрузки.
      Проверка: тесты состояния receipt и backoff; живой прогон на стенде.

## 3. Маршрутизация

- [x] 3.1 Target правила для mihomo (fwmark/tun) в `kernel/plan.rs`;
      зона не может одновременно идти в AWG и mihomo — явная ошибка.
      Проверка: `cargo test -p nfqws2-awg-rules`.
- [x] 3.2 Hooks mihomo (ip rule/nft) рядом с панельными правилами;
      на Keenetic — отдельная таблица, политики прошивки не трогаются.
      Проверка: unit-тесты плана + живой стенд.

## 4. Подписки и UI

- [ ] 4.1.1 Подписка: URL + расписание обновления, ответ только в приватный
      каталог `<data>/mihomo/subscriptions/` (0600), секреты не пишутся в
      логи/трейс/UI. Сетевой запрос мокируется в тестах.
      Проверка: тесты маскирования секретов и расписания.
- [ ] 4.1.2 Тесты подписки: валидный/битый ответ, расписание обновления;
      `cargo test -p nfqws2-mihomo`.
- [ ] 4.2.1 UI: вкладка mihomo — статус, узлы/группы, правила, перезапуск
      (`frontend/src/features/mihomo/`).
      Проверка: `npm --prefix frontend test -- --run`.
- [ ] 4.2.2 Пройти `ui-checklist` и браузерную проверку вкладки mihomo
      (loading/empty/error, 375/768/1280, клавиатура).

## 5. Выкатка

- [ ] 5.1.1 Пакет mipsel/arm64, установка на OpenWrt-стенд.
      Проверка: `scripts/build-compact-feed.py`/`scripts/build-rust-compact.sh`,
      установка на OpenWrt-стенд; `scripts/agent/check.sh --fast`, сборка в CI.
- [ ] 5.1.2 Установка на Keenetic — только по отдельной команде владельца.
