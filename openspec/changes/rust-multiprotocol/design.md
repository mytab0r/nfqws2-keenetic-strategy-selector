# Design: rust-multiprotocol

## 1. Крейт `rust/proxy` (`nfqws2-proxy`)

Бинарь `n2s-proxy` + библиотека. Только Rust, TLS через `rustls`/`ring`
(не aws-lc, не BoringSSL).

Зависимости: `tokio` (net, io, rt, signal), `rustls`+`tokio-rustls` ring,
`shaped-rustls` (REALITY ClientHello), `quinn`/`h3`/`h3-quinn` (Hysteria2),
`aes-gcm`, `chacha20poly1305`, `hkdf`, `sha1`, `sha2`, `md-5`, `rand`,
`serde`, `serde_json`, `socket2`, `libc`, `nfqws2-tls-roots` (path `../tls-roots`,
без `webpki-roots`), `base64`, `hex`.

### Модель конфигурации (`<data>/proxy.json`, 0600)

```json
{
  "version": 1,
  "inbound": { "socks5": "127.0.0.1:7890", "http": "127.0.0.1:7891", "tproxy": "0.0.0.0:7893" },
  "connections": [
    { "id": "uuid", "name": "…", "uri": "vless://…", "enabled": true }
  ],
  "active": "id"
}
```

URI поддерживаются: `vless://`, `trojan://`, `ss://` (SIP002), `hy2://`/
`hysteria2://`. Пароль/ключ не логируются; API маскирует пароль (как mihomo
wrapper). Резолв адреса сервера — системный `lookup_host`, для домена
подключение по первому адресу.

### Протоколы (CLI: `n2s-proxy run --config <path>`, `check --config <path>`, `--version`)

Общий интерфейс: `dial(conn, target host:port) -> AsyncRead+AsyncWrite`
поверх TCP-потока до сервера; каждый outbound сам устанавливает транспорт
(plain TCP / TLS / QUIC) и шлёт запрос.

- **VLESS**: UUID 16 байт, версия 0, addons len 0, cmd 1 (TCP), порт BE,
  ATYP+адрес; ответ — версия 0 + addons len. Транспорт: TLS (`security=tls`,
  SNI, ALPN h2/http1.1 → HTTP/1.1), REALITY (`security=reality`, pbk, sid,
  fp). REALITY: `shaped-rustls` customizer с фиксированным X25519
  (кастомный `SupportedKxGroup`, публичный ключ клиента — фиксированный на
  соединение), `session_id` 32 нулевых байт, который finalizer замещает
  запечатанными AES-256-GCM 32 байтами (`auth_key = HKDF-SHA256(shared,
  salt=client_random[..20], info="REALITY")`, nonce = `client_random[20..32]`,
  AAD = ClientHello с обнулённым `session_id`, plaintext
  `[26,12,31,0][timestamp BE][short_id 8]` (ClientVer Xray `[26,12,31]`); проверка Ed25519-сертификата через
  `HMAC-SHA512(auth_key, pubkey)` (или SPKI), fallback WebPKI/insecure.
  **Известное ограничение:** REALITY не проверен против живого Xray-сервера.
  `public_key`/`short_id` проверяются на входе.
- **Trojan**: TLS (sni/allowInsecure) + SHA224(password) hex + CRLF + cmd 1 +
  ATYP+addr+port + CRLF + данные; ответ — только данные.
- **Shadowsocks** (classic AEAD): EVP_BytesToKey MD5, salt=key_len, subkey
  HKDF-SHA1(salt,"ss-subkey"), чанки `[len u16 BE][tag][payload][tag]`,
  nonce little-endian counter; первый payload — ATYP+addr+port.
- **Hysteria2**: QUIC (quinn) + HTTP/3 (h3) на `quinn`/`h3`/`h3-quinn` +
  `rustls` (ring), без вендоринга `hysteria2` и без aws-lc. Auth:
  `POST https://hysteria/auth` с заголовками `Hysteria-Auth`,
  `Hysteria-CC-RX`, `Hysteria-Padding`; сервер отвечает HTTP 233 (`HyOK`),
  иначе ошибка. TCP — через raw QUIC bidirectional stream на том же
  соединении (не HTTP/3, не CONNECT/ATYP): `TCPRequest` =
  varint(0x401), varint(addr_len), `"host:port"`, varint(pad_len), padding;
  `TCPResponse` = status u8, varint(msg_len), msg, varint(pad_len), padding;
  статус 0 = OK, затем raw payload. Порт-хопинг (`mport`) — перебор портов
  из диапазона при ошибке. TLS: sni/insecure + корни `nfqws2-tls-roots`.
  `obfs=salamander` + `obfs-password` (BLAKE2b-256) обязательны к поддержке;
  неизвестный `obfs` — явная ошибка. Нет UDP relay, pinSHA256,
  per-packet hopping. Реализация — `rust/proxy/src/protocols/hysteria2.rs`.

Inbound:
- SOCKS5 (без auth, только loopback) + HTTP CONNECT на loopback; `tproxy`
  на `0.0.0.0:7893` (не loopback) принимает прозрачные TCP-соединения
  (`IP_TRANSPARENT`), оригинальный адрес — `getsockname()`
  (`IP_ORIGDSTADDR`/`IPV6_ORIGDSTADDR`, не `SO_ORIGINAL_DST`), выбирает
  активное подключение. Только TCP.
- Все ошибки протокола возвращают явную ошибку в статус/лог без секретов.
- `/tmp`/память: без буферизации всего потока; копирование tokio
  `copy_bidirectional` (или ручной цикл с ограничением буфера 16КиБ).

CLI статус: файл `<data>/proxy-state.json` (0600, атомарная запись) со
схемой `{pid:u32, updated_at:i64, active_uri_id:Option<String>,
listen:{socks5,http,tproxy}, connections:{"<id>":{enabled,status,
last_error?}}, last_error?}`; пишется при старте и по SIGHUP, панель читает
его. SIGHUP перечитывает конфиг и влияет на **новые** соединения (уже
открытые не прерываются); Trojan не ждёт ответного hash от сервера.

## 2. Панель

- `rust/panel/src/proxy.rs`: `GET/POST/PUT/DELETE /api/proxy/connections`,
  `POST /api/proxy/import` (URI/список/base64, контракт §7),
  `POST /api/proxy/active`, `GET/POST/DELETE /api/proxy/subscriptions`,
  `POST /api/proxy/subscriptions/{id}/refresh`, `GET /api/proxy/status`,
  `POST /api/proxy/apply`. Конфиг — `<data>/proxy.json`, пишется атомарно
  0600, перезапуск процесса `n2s-proxy` при изменении. Подписки —
  `<data>/proxy-subscriptions.json` 0600 (URL, интервал, кеш; обновление по
  кнопке/таймеру, без утечки секретов; лимиты §10).
- `modules/registry.rs`: модуль `proxy`, `ModuleKind::Binary` (бинарь
  `n2s-proxy`, единственный источник — фид-пакет `nfqws2-strategy-proxy`,
  `feed_package: Some("nfqws2-strategy-proxy")`, `version_args:
  Some(&["--version"])`, `version_parser` разбирает `n2s-proxy <ver>`),
  `enabled` управляет запуском демона. `modules/install.rs` уже умеет
  install/update/build; добавить сборку в `build-rust-compact.sh` и
  `build-compact-feed.py`.
- Удалить `rust/mihomo` и `rust/panel/src/mihomo.rs` (+ зависимость,
  routes, тесты mihomo wrapper). `rust/awg-profile`/`awg-rules` переименовать
  или оставить исторические имена констант только там, где они нужны
  (лучше ввести `PROXY_*` и удалить `MIHOMO_*`).
- Доктор: проверка модуля `proxy` (установлен/включён/запущен/порт), лечит
  и применяет сохранённую маршрутизацию (как другие проверки).

## 3. Маршрутизация (`awg-rules`)

- `model.rs`: `route: "direct" | "tunnel" | "proxy"`, валидация.
- `kernel/plan.rs`: `Target::Proxy { mode }` (tproxy/fwmark) на порту 7893,
  mark `0x00080000` (свободен от масок `0x1ff00000`, `0x3ff00000`,
  `0x20000000`, `0x40000000`, `0x8000d500/0x8000ff80`; закрепляется тестом),
  table `17841`, pref `70`, dev `lo`; nft `n2s_proxy`. `Target::Proxy`/
  `PROXY_*`/`proxy_hooks` вместо `Mihomo*`; apply/verify/rollback/inventory
  реально создают/снимают таблицу, ip rule и local route и не зависят от
  внешнего бинаря.
- UI/routing: выбор цели `proxy` для домен/ip-правил; сохранённое состояние
  применяется автоматически при старте/изменении (doctor/apply).

## 4. Удаление Go-хвостов

- Удалить `rust/mihomo` из workspace и панели, `/api/mihomo/*`; обновить
  фронтенд (если остались вызовы) и доки.
- VPS-bootstrap (`rust/awg-profile/src/deploy/bootstrap.rs` и legacy
  `internal/services/awg/*`) в этом change **не меняется** — вынесен в
  эскалацию `agents/escalations/E-vps-awgtun-bootstrap.md`.
- Проверить фид (`build-compact-feed.py`) и `packaging` на Go-бинари
  (mihomo и прочие non-Rust пакеты), кроме зафиксированного VPS-bootstrap.

## 5. Безопасность

- Секреты (UUID, пароли, ключи, URL подписок) не пишутся в логи/ошибки
  ответов API в открытом виде (маска `***`), файлы конфигов 0600.
- SOCKS5/HTTP inbound только loopback; TPROXY только `lo`/`prerouting` с
  mark, как в существующей схеме mihomo.
- TLS-верификация по умолчанию включена; `allowInsecure` — только явный
  флаг пользователя из URI; REALITY проверяет публичный ключ.
- Проверка ELF/SHA256 установки модуля — существующий `modules/install.rs`.

## 6. Тестирование

- Unit: URI парсеры (валидные/битые, маскирование секретов); VLESS
  encode/decode; Trojan handshake; SS AEAD encrypt/decrypt с известным
  вектором/loopback-сервером; REALITY auth_client_hello и проверка
  session_id; Hysteria2 varint/HTTP-запрос на мок-QUIC или unit-парсер.
- Integration: `n2s-proxy` SOCKS5 → локальный mock VLESS/Trojan/SS сервер →
  echo-target; проверка байтов и ошибок; TPROXY-функции насколько возможно
  без root (unit на parse оригинального адреса).
- Panel: HTTP API тесты с temp data dir (CRUD/маскирование/импорт/статус),
  registry invariant тест.
- awg-rules: план с `proxy` содержит nft/ip rule на 7893; invalid route
  отвергается; существующие тесты зелёные.
- Gate: `scripts/agent/check.sh --fast` перед коммитами, полный перед PR;
  сборка compact host + mipsel; evidence JSON; ручная проверка на роутере
  только после отдельной команды владельца.

## 7. Контракт API и CLI (для параллельной реализации)

`n2s-proxy`:
- `n2s-proxy check --config <path>` — валидирует JSON, печатает
  `{"ok":true,...}` или ошибку (без секретов), код 0/2.
- `n2s-proxy run --config <path>` — слушает inbound из конфига, пишет
  `<data>/proxy-state.json` (0600) атомарно: `{pid,updated_at,active_uri_id,
  listen:{socks5,http,tproxy},connections:{...},last_error}`; по SIGHUP
  перечитывает конфиг.
- `--version` печатает `n2s-proxy <версия>`.
Конфиг `<data>/proxy.json` (0600): `{version:1,inbound:{socks5,http,tproxy},
connections:[{id,name,uri,enabled}],active}`; URI — канонический
`vless://|trojan://|ss://|hy2://`. Секреты в state-файл не пишутся.

Панель (JSON, все ответы маскируют секреты: `uri` содержит `***` вместо
UUID/пароля/ключа, либо отдаётся `protocol/server/port/name`):
- `GET /api/proxy/status` → `{installed,enabled,running,pid,active_id,
  listen,connections_count,last_error}`.
- `GET /api/proxy/connections` → `{connections:[{id,name,protocol,server,
  port,active,enabled,status,last_error}],active_id}`.
- `POST /api/proxy/connections {uri,name?}` → `{connection}` (400 при
  невалидном URI); `PUT /api/proxy/connections/{id} {name?,enabled?}`;
  `DELETE /api/proxy/connections/{id}`; `POST /api/proxy/active {id|null}`.
- `POST /api/proxy/import {text}` — список URI/`base64` подписки →
  `{added,skipped,errors:[...]}`.
- `GET /api/proxy/subscriptions` → `{subscriptions:[{id,name,url_masked,
  updated_at,count,error}]}`; `POST /api/proxy/subscriptions {url,name?}`;
  `DELETE /api/proxy/subscriptions/{id}`; `POST
  /api/proxy/subscriptions/{id}/refresh`.
- `POST /api/proxy/apply` — перечитать конфиг/перезапустить процесс; любые
  изменения CRUD применяются автоматически (без ручного apply).
- `GET /api/modules` содержит модуль `id="proxy"`.

UI: страница `/proxy` «Прокси-подключения» (не `/connections`) — статус,
список, добавление URI/подписки, активация, удаление, ошибки; навигация в
SideNav.

## 8. Решения по gate #1

- **Крипто/зависимости:** только `ring` (как в остальных крейтах репозитория:
  `rust/panel/Cargo.toml:41`, `rust/runs/Cargo.toml:29` — проект уже собирает
  mipsel с ring/rustls); `shaped-rustls` — `default-features=false,
  features=["ring","std","tls12","logging"]`; Hysteria2 реализуется на
  `quinn`/`h3`/`h3-quinn` + `rustls` (ring), без вендоринга `hysteria2` и без
  aws-lc/BoringSSL. Корневые сертификаты — из `nfqws2-tls-roots`, без
  `webpki-roots`. Первая задача после каркаса — `cargo check -p
  nfqws2-proxy --target mipsel-unknown-linux-musl` (build-std, toolchain
  nightly-2026-07-11) до написания протоколов; красный mipsel = блокер
  change, не тихий пропуск.
- **Применение маршрутизации:** `Target::Proxy`/`PROXY_*` рендерят nft/ip
  rule, а apply-слой `rust/awg-rules` обязан реально устанавливать/снимать
  таблицу `inet n2s_proxy` и ip rule (не только план). Если apply-слой не
  имеет хука для внешних таблиц — добавить его в этом change с тестами
  (fake router/юнит на команды). Доктор проверяет наличие таблицы/правил
  для зон с `route: "proxy"` и лечит через тот же apply.
- **Реестр модулей:** в `REGISTRY` нет и не было дескриптора `mihomo`
  (`rust/panel/src/modules/registry.rs:135` явно запрещает его); удаление
  mihomo не трогает реестр, кроме добавления `proxy` и чистки тестовых
  фикстур/строк `mihomo` на нейтральные (`proxy`).
- **Конвертеры `rust/mihomo/src/convert/*`:** не переносятся; URI-парсеры
  vless/trojan/ss/hysteria2 реализуются заново в `rust/proxy` под нужды
  клиента. Вся папка `rust/mihomo` и `rust/panel/src/mihomo.rs` удаляются
  вместе с их тестами; новые API-тесты `/api/proxy/*` заменяют покрытие.
- **Bootstrap:** `bootstrap.rs` содержит `include_str!` legacy-скриптов из
  `internal/`; legacy-файлы не редактируются (AGENTS §5). В этом change
  `bootstrap.rs` не меняется — решение о серверной роли `awgtun-cli`
  отслеживается эскалацией `E-vps-awgtun-bootstrap`; критерии change
  ограничены поставкой панели (mihomo/фид).

## 9. Потоки применения (параллельно, разные worktree)

- **Поток A — `rust/proxy`:** каркас, inbound/TProxy, VLESS+TLS/REALITY,
  Trojan, Shadowsocks, Hysteria2, тесты; правит только `rust/proxy/**` и
  строку member в корневом `Cargo.toml` (+lock).
- **Поток B — маршрутизация:** `rust/awg-rules/**` (модель, plan, apply/
  inventory) и тесты; без панели/фронта. Доктор/автоприменение — поток E
  после слияния B и C; `bootstrap.rs` не трогается.
- **Поток C — панель/API/модуль:** `rust/panel/**`, удаление `rust/mihomo/**`,
  `scripts/build-rust-compact.sh`, `scripts/build-compact-feed.py`; API по
  §7, зависимость от `n2s-proxy` только через процесс/файлы.
- **Поток D — UI:** `frontend/**` по API §7; зависимость только от JSON-
  контракта, не от кода панели.

## 10. Уточнения по gate #1 (critic, 2027-01-01)

- **Маршрутизация `proxy`:** `route: "proxy"` — самостоятельная цель без
  привязки к AWG-строке (`tunnel_id` не требуется); `direction()` для неё не
  используется как `tunnel`. `Plan` получает синтетический `Target::Proxy`.
  Apply/verify/rollback/inventory в `rust/awg-rules/src/kernel` реально
  создают/снимают: nft table `inet n2s_proxy` (только `tcp`):
  - цепочка `prerouting` — `meta mark set 0x80000` и `tproxy ... to :7893`;
  - цепочка `output` — **только** `meta mark set 0x80000` (`tproxy` в output
    ядро отклоняет);
  `ip rule` pref 70 lookup 17841 с `fwmark 0x80000` **без маски**
  `0xff000000` (маска ловила бы весь трафик); `ip route add local default dev
  lo table 17841` (v4/v6). UDP в proxy-цель не попадает (вне scope).
  Маршрутизация согласована с verify/inventory/doctor: verify проверяет
  наличие таблицы/правила/маршрута, heal пересоздаёт расхождения.
  Тесты: юнит плана + fake-router на команды apply/rollback + проверкаabsence
  конфликта марок; netns-прототип TPROXY в лаборатории.
- **TPROXY inbound:** bind `0.0.0.0:7893` (не loopback) с `IP_TRANSPARENT`;
  оригинальный адрес — `getsockname()` (`IP_ORIGDSTADDR`/`IPV6_ORIGDSTADDR`),
  не `SO_ORIGINAL_DST`. Только TCP. Тесты: unit на разбор sockaddr +
  интеграция на loopback/лабе.
- **REALITY:** аутентификация сервера обязательна: leaf-сертификат
  принимается, если его Ed25519 SPKI и поле `signature` равны
  `HMAC-SHA512(auth_key, spki)`, где `auth_key = HKDF-SHA256(shared_secret,
  salt=client_random[..20], info="REALITY")` (как Xray `VerifyPeerCertificate`,
  проверено по XTLS/Xray-core `transport/internet/reality/reality.go`), иначе
  — обычная WebPKI-проверка цепочки по SNI; самоподписанный чужой сертификат
  отклоняется (негативный тест). Для REALITY используется `shaped-rustls`
  (один адаптер `ShapedTlsStream`), для остального TLS — `tokio-rustls`;
  два стека rustls допустимы, размер бинаря контролируется (лимит < 12 MiB
  на mipsel, RSS idle < 24 MiB — замер в evidence).
- **Hysteria2:** `hysteria2 0.1.6` не берём (нет ring-провайдера/нужен патч);
  реализация на `quinn`/`h3`/`rustls` с ring. Семантика: случайный выбор
  порта из `mport` (перевыбор при неудаче), `obfs=salamander` +
  `obfs-password` в scope (иначе явная ошибка), параметры `up`/`down` → в
  `Hysteria-CC-RX`, `sni`/`insecure`; `/auth` отвечает HTTP 233 (`HyOK`),
  иначе ошибка без секретов.
- **Mihomo decommission:** данные `<data>/mihomo/*` не удаляются — остаются
  read-only архивом; импорт `vless/trojan/ss/hy2` из старого `config.yaml`
  не обещается (в CHANGELOG явно). WireGuard/OVPN/Mieru/TrustTunnel из
  `rust/mihomo/convert` в scope не входят и в UI не показываются. Удаление
  выполняется после работы `/api/proxy/*` и UI.
- **Подписки/безопасность:** `proxy.json` и `proxy-subscriptions.json` —
  0600; fetch только `http(s)`, лимит тела 2 MiB, таймаут 15 с, максимум 3
  редиректа; URL маскируется в API/логах; `plugin=` и SS2022-методы
  отвергаются явной ошибкой. DNS-резолв — системный (утечка DNS допустима,
  документировано).
- **UI:** путь `/proxy`, название «Прокси-подключения» (не конфликтует с
  существующим `/connections` «Соединения»).
- **Модуль:** единственный источник — фид `nfqws2-strategy-proxy`
  (`feed_package`), `binary: Some("n2s-proxy")`, `version_args:
  Some(&["--version"])`, `version_parser` разбирает `n2s-proxy <ver>`;
  сборка в `build-rust-compact.sh`/`build-compact-feed.py` с SHA-256 пином
  как у awgtun.
- **Ограничения (§10):**
  - REALITY реализован на X25519 (без X25519MLKEM768, нужного новым Xray-серверам).
  - XTLS Vision и `flow=xtls-rprx-vision` не поддерживаются (вне scope — см.
    proposal §«Не входит»).
  - VLESS `flow` не отправляется в addons.
  - Сборка `shaped-rustls`/`quinn`/`h3` под mipsel-soft-float не проверена;
    совместимость REALITY с публичным Xray-сервером не доказана (нужен стенд).
- **Не проверено (открытые вопросы):** наличие серверной роли `awgtun-cli` для VPS.
- **VPS bootstrap:** выносится в отдельный change/эскалацию
  (`agents/escalations/E-vps-awgtun-bootstrap.md`), т.к. серверная роль
  `awgtun-cli` на VPS не доказана; в этом change Go-скрипты `internal/**`
  не трогаются, `bootstrap.rs` не меняется. Основная цель «нет Go-бинарей в
  поставке панели» закрывается удалением mihomo; VPS-деплой отслеживается
  эскалацией.
- **Тесты протоколов:** обязательны known-answer/независимые векторы
  (SS AEAD официальные, REALITY captured ClientHello + HMAC-сертификат,
  VLESS/Trojan байтовые фикстуры), а не только симметричный mock; конформанс
  против эталонных серверов — стенд/лаба вне CI.
- **Границы/этапы:** change выполняется этапами с зелёным гейтом на каждом:
  (1) `rust/proxy` core (VLESS TLS, Trojan, SS AEAD, SOCKS5/HTTP/TProxy) +
  панель/API/UI/модуль; (2) REALITY; (3) Hysteria2; (4) `awg-rules`
  proxy-цель + apply + доктор; (5) decommission mihomo. Живой роутер —
  owner-gated проверка после сборки пакета, не блокирует мерж кода.
