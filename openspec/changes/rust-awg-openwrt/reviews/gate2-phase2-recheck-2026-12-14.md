# Gate #2 (recheck): фаза 2, AWG OpenWrt-first

- Change: `openspec/changes/rust-awg-openwrt/`
- Проверено: `git show 666045a` поверх `4105d12` (ветка `n2s`), рабочее
  дерево содержит только дополнительные тесты (незакоммичены: `runtime.rs`
  nwg-тест, `awg-rules/plan.rs` nwg-тест; поведение не меняют).
- Предыдущий отчёт: `reviews/gate2-phase2-2026-12-14.md` (находки 1–7).
- Локально: `cargo test -p nfqws2-awg-profile --lib` — 258 passed, 0 failed,
  4 ignored.

## Сводка по находкам

1. **Закрыта.** `start_kernel` (`rust/awg-profile/src/client/linux.rs:1280-1377`)
   удаляет созданный линк при любом `Err` (1366-1374, ошибка уборки
   прикладывается к исходной через `io::Error::other`) и при `Ok(false)`
   (1360-1364, ошибка `remove_kernel_link` не глотается). Существующий линк
   без маркера с `spec.id` отвергается до любых `ip`/`awg` команд
   (1323-1327), чужой не удаляется. Маркер снимается в `remove_kernel_link`
   (1265-1278) и в `Kernel::stop` (1118-1128). Остаточные края — см. новые
   находки N1, N2.

2. **Закрыта.** `Kernel` реализует `active_replacement_peer`
   (`linux.rs:1157-1161`), `go_full_primary_peer` (1173-1186),
   `native_removal_seal` (1188-1190), `verified_routed_mtu` (1192-1228) не
   заглушками: dump через `runtime::dump_peer` (`runtime.rs:561-577`,
   свежесть рукопожатия через `firmware::matching_peer`), MTU и `flags` из
   sysfs (`linux.rs:1075-1086`, 1177-1181), `seal` с валидными полями
   (`kernel_seal`, 1046-1063; `NativeRemovalSeal::valid`,
   `client/removal.rs:44-66`). `provisional`/`expected_outer`/вложенный
   транспорт дают явную ошибку (1157-1161, 1193-1195), seeded `fingerprint`
   — SHA256 `spec.conf` как в userspace (1102, ср. `client.rs:700`),
   `socket_mark: 0` согласован с `verify_routed_disable_owner`
   (`client.rs:723-728`). `probe()` пробрасывает ошибку dump (1130-1141),
   `snapshot()` — через `firmware_detail_from` (1143-1154). Остаточный
   пробел — новые находки N3 (cold-метод).

3. **Закрыта.** Тесты не тавтологии: `start_kernel_*` (linux.rs:1866-2150)
   вызывают реальный `start_kernel` с mock-`Runner`, проверяют
   последовательность команд (`ip link add`, `awg setconf ... /dev/stdin`,
   `ip addr replace ... noprefixroute`, `ip link set ... mtu ... up`),
   наличие/удаление маркера, откат при `Err` apply/адреса, `Ok(false)`,
   отказ уборки, отказ чужого линка, переиспользование своего. `kernel_conf`
   (1856-1864), `kernel_mode_active` (1900+), `kernel_unsupported_error`
   (2050+), `Kernel` routed-методы на реальном dump/sysfs (2090-2170),
   `probe`/`stop` (2180+), `kernel::version` modinfo/apk
   (`kernel.rs:258-272`), runtime no-socket ветки через реальные
   `client_detail`/`marked_routing_peer_inner` с инъекцией `runner`
   (`runtime.rs:906-951`). Всё зелёное локально. Попис недопокрытых краёв —
   N4.

4. **Закрыта.** `noprefixroute` в ядерном пути (`linux.rs:1338-1341`), в
   тесте проверяется точная строка команды (1893, 2047). Адреса валидируются
   до `ip link add` (1299-1310). Остаточная неполнота валидации — N5.

5. **Закрыта.** `unsupported()` сужен до `einval`/`eopnotsupp`/`invalid
   argument`/`operation not supported`/`line unrecognized`
   (`kernel.rs:68-80`), `configuration parsing error`/`not supported`
   убраны. В наружном сообщении больше нет `stderr.trim()` — только
   статическая классификация `refusal_reason` (`kernel.rs:50-56, 82-96`);
   тест проверяет отсутствие `SECRET` и `Not supported` (239-260). Прочие
   `Err` раннера (`router-command` таймаут/spawn) не содержат stderr
   (CommandExit печатает только программу и статус).

6. **Закрыта.** `engine_unavailable_text()` (`linux.rs:1250-1255`) даёт
   текст спеки «движок недоступен для <arch>: нужен kmod-amneziawg или
   awgtun-cli из сборки под версию OpenWrt»; ветка при отсутствии модуля и
   артефакта — 1403-1405 (раньше возвращала старый текст про
   amneziawg-go/tun). `kernel_unsupported_error` (1257-1263) объединяет
   отказ ядра и недоступность движка. `/dev/stdin` (`kernel.rs:43`)
   подтверждён на стенде (`printf '%s' "$CONF" | awg setconf awg77
   /dev/stdin` → rc=0). Оговорка про текст на не-OpenWrt — N6.

7. **Закрыта.** Маркер владения —
   `<root>/var/run/amneziawg/<iface>.n2s-kernel` (`linux.rs:1041-1044`,
   на роутере `/var/run/amneziawg/awgN.n2s-kernel`). Пишется только после
   успешного `ip link add` (1311-1319), при ошибке записи линк удаляется.
   При существующем линке принимается только маркер с `spec.id`
   (1324-1327). Снимается при откате (1360-1374) и в `Kernel::stop`
   (1123-1127). Чужой линк не трогается (тест 2010-2024). Края — N1, N2, N7.

## Находка N1: ошибка удаления линка теряется при сбое записи маркера
- Gate: review
- Риск: minor
- Доказательство: `rust/awg-profile/src/client/linux.rs:1313-1319` —
  при ошибке `create_dir_all`/`fs::write(marker)` вызывается
  `let _ = run.run("ip", ..., link del ...)`, ошибка `ip link del`
  проглатывается. Это единственный оставшийся путь, где ошибка уборки не
  доносится до вызывающего.
- Альтернатива: использовать `remove_kernel_link` с прикладыванием ошибки к
  исходной (как в 1366-1374) — принято бы, но не блокирует.
- Статус: open

## Находка N2: `Ok(false)`/`Err` на уже существующем своём линке не удаляет его
- Gate: review
- Риск: minor
- Доказательство: `linux.rs:1359-1375` — уборка только при `created`.
  Если линк был свой (маркер `spec.id`), ядро отклонило профиль
  (`Ok(false)`), линк и маркер остаются, и `start()` (1396-1402) уходит в
  userspace-ветку на тот же iface: ядерный `awgN` конфликтует с userspace
  движком. Аналогично `Err` после успешного `apply` оставляет частично
  применённый конфиг на старом линке. Для `created=false` это не чужой
  линк, поэтому требование «не удалять чужой» не нарушается, но fallback
  ломается.
- Альтернатива: при `Ok(false)` удалять линк и при `created=false` (если
  он наш по маркеру); при `Err` — решить явно (откатывать или оставлять).
- Статус: open

## Находка N3: `Kernel` не реализует `configured_cold_replacement_peer`
- Gate: review
- Риск: minor (семантика routed-failover с числовым пулом; вне списка 4
  методов находки 2)
- Доказательство: дефолт `Tunnel::configured_cold_replacement_peer`
  (`rust/awg-profile/src/client.rs:210-218`) возвращает `Unsupported`;
  `Kernel` его не переопределяет (`linux.rs:1113-1228`). Вызывается в
  `removal.rs:1965-1973` (`ReplacementSample::ColdConfigured`, путь
  `routing_cold_numeric_replacement_peer`, `removal.rs:2148-2185`) — для
  ядерного профиля с `endpoint_backups`/cold-переносом вернётся
  `Unsupported`. Явная ошибка, тихого отказа нет, но routed-сценарий
  недоступен.
- Альтернатива: реализовать аналог — `flags & IFF_UP` (без `tun_flags`, у
  ядерного линка его нет) + `dump_peer` + проверка `handshake == 0` при
  `before_first_handshake`; или задокументировать отказ в задаче.
- Статус: open

## Находка N4: тестовые пробелы по краям
- Gate: review
- Риск: minor
- Доказательство: нет тестов на: откат при ошибке `ip link set` (тот же
  замыкающий путь, что и addr, но отдельная команда); ветку ошибки записи
  маркера (N1); `Ok(false)` на существующем своём линке (N2);
  `verified_routed_mtu` при `status_unavailable`/`WouldBlock` (не
  подключён, handshake stale); `start()` целиком (только предикат
  `kernel_mode_active`, т.к. `start()` требует `root == "/"`).
- Альтернатива: добавить 2-3 теста на эти ветки — не блокирует.
- Статус: open

## Находка N5: валидация адресов в ядерном пути слабее userspace-`check_path`
- Gate: review
- Риск: minor
- Доказательство: `linux.rs:1299-1310` проверяет только `host` (parse,
  loopback/multicast/unspecified). Не проверяются: префикс
  (`10.9.0.2/99` пройдёт, упадёт на `ip addr` с откатом), совпадение
  `host == endpoint.ip()`, занятость адреса на других интерфейсах
  (userspace `check_path`, `linux.rs:56-79`, делает и то и другое),
  лимит 32 адреса (userspace 1413-1415). Откат при этом срабатывает, т.е.
  это не data loss.
- Альтернатива: переиспользовать `check_path` (до `ip link add` он не
  трогает линк, только читает `ip -o addr show`) и валидировать префикс.
- Статус: open

## Находка N6: текст `engine_unavailable_text` предполагает OpenWrt на любой платформе
- Gate: review
- Риск: minor
- Доказательство: `linux.rs:1250-1255, 1403-1405` — общий `start()` для всех
  Linux-роутеров; на Keenetic (не OpenWrt) при отсутствии бинаря движка
  пользователь увидит «нужен kmod-amneziawg или awgtun-cli из сборки под
  версию OpenWrt» вместо прежнего текста про amneziawg-go. Для задачи
  OpenWrt-first текст соответствует спеке; на других платформах может
  вводить в заблуждение.
- Альтернатива: различать платформу (firmware Keenetic/OpenWrt) — не
  блокирует фазу 2.
- Статус: open

## Находка N7: окно между `ip link add` и записью маркера
- Gate: review
- Риск: minor
- Доказательство: `linux.rs:1311-1319` — `ip link add` и `fs::write(marker)`
  не атомарны; при убийстве процесса панели в этом окне останется
  неотслеживаемый линк без маркера, и следующий `start_kernel` отвергнет
  его как чужой («интерфейс управляется другим процессом», 1324-1327) до
  ручной уборки. Окно микросекундное, reboot (/var/run + sysfs) его
  закрывает. Также смена `id` профиля на том же iface без stop старого
  туннеля даст тот же отказ.
- Альтернатива: писать маркер до `ip link add` с откатом по ошибке
  создания — меняет лишь направление окна.
- Статус: open

## Что не проверял

- Живой роутер/OpenWrt (кроме подтверждённого родителем `/dev/stdin`).
- Полный прогон `cargo test`/`clippy -D warnings` по остальным крейтам
  рабочей области (нёфронт/панель); `nfqws2-awg-rules`
  с незакоммиченным тестом не запускал.
- Реальный вывод `kmod-amneziawg` на `EINVAL`/`EOPNOTSUPP` (классификация
  по-прежнему опирается на формат wireguard-tools).
- Поведение `configured_cold_replacement_peer` в UI/сценариях failover
  вживую.

## Итого: approve (PASS)

Все 7 находок предыдущего gate закрыты; N1–N7 — minor, не блокируют.
