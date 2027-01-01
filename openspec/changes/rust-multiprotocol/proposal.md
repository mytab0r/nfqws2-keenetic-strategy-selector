# Change: rust-multiprotocol — мультипротокольное ядро на Rust вместо внешнего mihomo

## Зачем

Цель владельца (`docs/goal.md`): панель полностью на Rust, поддерживает
несколько протоколов подключений (как ShadowRocket: VLESS/Reality, Trojan,
Shadowsocks, Hysteria2 и др.), модули ставятся из панели, доктор сам лечит
проверки, а сохранённая маршрутизация применяется автоматически.

Сейчас в живом коде:
- нет Rust-клиента прокси-протоколов: `rust/mihomo` — обёртка внешнего
  Go-бинарника `mihomo` через control API, сам бинарь не входит в compact-фид;
- `rust/awg-rules` знает только `direct|tunnel`, а `Target::Mihomo`/константы
  `MIHOMO_*` есть только в плане, не в применении;
- `rust/awg-profile/src/deploy/bootstrap.rs` для VPS всё ещё ищет
  `amneziawg-go`/`awg-quick`;
- в реестре модулей (`rust/panel/src/modules/registry.rs`) нет прокси-модуля,
  в UI нет управления подключениями.

## Цель

1. Новый крейт `rust/proxy` (`nfqws2-proxy`, бинарь `n2s-proxy`) — чисто
   Rust-клиент: VLESS (TLS и REALITY), Trojan, Shadowsocks (AEAD), Hysteria2;
   входящие SOCKS5/HTTP и прозрачный TCP TPROXY на порту 7893. Без Go,
   BoringSSL и aws-lc (только `ring`/`rustls` и существующие Rust-крейты).
2. Панель управляет подключениями и подписками через собственный API
   `/api/proxy/*` и UI «Подключения»; модуль `proxy` в реестре модулей
   (детект/установка/обновление/включение как у остальных Rust-модулей).
3. Маршрутизация: цель зоны `proxy` в `awg-rules` (nft TPROXY + ip rule на
   7893) реально применяется, сохранённые правила применяются автоматически
   (доктор/apply), а `direct|tunnel` не ломаются.
4. Удалить non-Rust хвосты поставки панели: обёртку `rust/mihomo` и
   зависимость панели от неё, не-Rust пакеты из фида. VPS-bootstrap AWG
   (`amneziawg-go`/`awg-quick`) выносится в отдельную эскалацию
   `E-vps-awgtun-bootstrap` (серверная роль `awgtun-cli` не доказана) и не
   блокирует этот change.
5. Доказать: юнит/интеграционные тесты протоколов и маршрутизации, зелёный
   полный `scripts/agent/check.sh`, сборка compact-пакета и проверка на
   лаборатории/живом роутере по правилам AGENTS.md §7.

## Что меняется

- Новый член workspace `rust/proxy` с библиотекой и бинарём `n2s-proxy`.
- `rust/panel`: модуль `proxy` (конфиг, процесс, API `/api/proxy/*`,
  статус/ошибки), запись в `modules/registry.rs`, удаление `mihomo.rs` и
  `/api/mihomo/*`.
- `rust/awg-rules`: цель `proxy` (tproxy), plan/apply/inventory.
- `frontend`: страница `/proxy` «Прокси-подключения» (список, добавление по
  URI, импорт подписки, выбор активного, статус, ошибки), раздел модулей
  видит `proxy`.
- `scripts/build-rust-compact.sh`, `scripts/build-compact-feed.py`: сборка и
  упаковка `n2s-proxy`.
- `docs/`, `openspec/design/*`, `CHANGELOG.md`, `agents/memory/decisions/`,
  `agents/evidence/rust-multiprotocol.json`.

## Рассмотренные варианты

- **meow-rs (`meow-app`/`meow-proxy` 0.34.2, MIT)** — полный Rust-клон
  mihomo, но бинарь `meow` не даёт библиотечного запуска ядра, а
  `meow-proxy` тянет BoringSSL/quiche (плохо для mipsel/256MB и запрета
  non-Rust сборочных зависимостей). Отклонено как основа; протоколы сверяем
  по нему как по референсу.
- **xray-rs 3.5.1** — VLESS/REALITY/Trojan/SS/Hysteria, но REALITY-клиент
  неполный (только TLS с SNI, без авторизации ClientHello), поэтому как
  готовый клиент не годится.
- **shaped-rustls 0.23.4600** — форк rustls с API подмены ClientHello
  (fixed X25519, session_id, finalizer), явно поддерживает Xray REALITY;
  берём для REALITY с `ring`-криптографией.
- **shadowsocks crate 1.25** — тянет `shadowsocks-crypto/aws-lc`; на mipsel
  рискованно. Делаем классический AEAD (aes-128/256-gcm,
  chacha20-ietf-poly1305) сами на уже залоченных `aes-gcm`/`chacha20poly1305`
  + MD5/HKDF-SHA1; SS2022-методы и `plugin=` отвергаются явной ошибкой.
- **hysteria2 crate 0.1.6** — компактный QUIC-клиент (quinn+h3), но
  `rustls` с дефолтными фичами (aws-lc). Вендорим минимально пропатченную
  копию под `rust/vendor/hysteria2` с `rustls` ring-фичами и лицензией
  MulanPSL-2.0 (атрибуция в NOTICE), либо реализуем Hysteria2 на quinn/h3,
  если патч не проходит сборку mipsel.
- **TUIC** — `tuic`/`tuic-client` 0.0.0 (заглушки), `wind-tuic 0.6.2` на
  `wind-quic`/`wind-rustls` (не проверен на mipsel/ring); выносим за
  границу этого change до отдельной проверки совместимости.
- **Внешний mihomo** — Go-бинарь, противоречит цели Rust-only; удаляем.

## Границы

**Входит:** VLESS (TLS/REALITY), Trojan, Shadowsocks (AEAD classic),
Hysteria2 (TCP CONNECT), SOCKS5/HTTP inbound, TCP TPROXY inbound, API/UI
подключений и подписок, модуль `proxy`, цель маршрутизации `proxy`,
автоприменение сохранённых правил, удаление mihomo/Go-хвостов в bootstrap,
сборка/пакет/доктор/проверка.

**Не входит:** TUIC, UDP-релей (кроме QUIC-транспорта Hysteria2), Vision/XTLS
(при необходимости — следующий change), VMess, WireGuard/OVPN/Mieru/
TrustTunnel из старого mihomo, VPS-bootstrap AWG (эскалация
`E-vps-awgtun-bootstrap`), изменение `nfqws2` и его движка, прямая правка
конфигурации KeeneticOS (`ndmc`) и работа на роутере без отдельной явной
команды владельца.

## Критерии готовности

1. `cargo test -p nfqws2-proxy` зелёный: URI-парсеры, wire-форматы VLESS,
   Trojan, Shadowsocks, Hysteria2 (мок-сервер/loopback), REALITY
   ClientHello-авторизация, SOCKS5/HTTP вход.
2. `n2s-proxy` собран под host и минимум mipsel-musl; ELF не содержит
   Go/CGO/aws-lc/BoringSSL; размер и RSS в бюджете 256MB.
3. Панель: `/api/proxy/connections` CRUD/import/subscription/status,
   `/api/modules` содержит `proxy`; `/api/mihomo/*` и `rust/mihomo` удалены;
   UI «Подключения» работает (loading/empty/error, 375/768/1280).
4. `awg-rules`: зона с целью `proxy` даёт nft/ip rule на 7893 и применяется
   без ручных действий; doctor лечит/применяет сохранённое автоматически.
5. `rg -n 'mihomo' rust scripts packaging` не находит живых зависимостей
   (кроме исторических доков/комментариев и read-only архива данных);
   Go-хвосты VPS-bootstrap закрыты эскалацией `E-vps-awgtun-bootstrap`.
6. Полный `scripts/agent/check.sh` зелёный; compact-пакет собран; проверка
   на лаборатории задокументирована в evidence; живой роутер — отдельная
   owner-gated проверка после сборки пакета (AGENTS §7).
