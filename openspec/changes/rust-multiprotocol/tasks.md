# Tasks: rust-multiprotocol

## 0. Каркас (поток A, `rust/proxy/**`)
- [x] `T0.1` крейт `rust/proxy` (`nfqws2-proxy`, bin `n2s-proxy`): зависимости
      ring/rustls/shaped-rustls/quinn/h3/nfqws2-tls-roots; CLI `check --config`,
      `run --config`, `--version`; config `<data>/proxy.json`, URI-парсеры
      vless/trojan/ss/hy2 с маскированием секретов; state-файл 0600 (design §7).
- [x] `T0.2` сразу после каркаса: `cargo check -p nfqws2-proxy --target
      mipsel-unknown-linux-musl` (build-std, `nightly-2026-07-11`, как в
      `scripts/build-rust-compact.sh`); красный mipsel = блокер change.
- [x] `T0.3` SOCKS5 + HTTP CONNECT на loopback, TPROXY на `0.0.0.0:7893`
      (TCP, `IP_TRANSPARENT`, `getsockname`/`IP_ORIGDSTADDR`, НЕ
      `SO_ORIGINAL_DST`), выбор активного подключения, SIGHUP, state; тест
      разбора sockaddr (blocked by: T0.1).
  Проверка: `cargo test -p nfqws2-proxy`, `cargo fmt --check`, clippy по крейту.

## 1. Протоколы (поток A, `rust/proxy/**`)
- [x] `T1.1` VLESS TCP+TLS: UUID, request/response кодек, known-answer
      фикстура + loopback mock-сервер (blocked by: T0.1).
- [x] `T1.2` VLESS REALITY: shaped-rustls ClientHello (fixed X25519,
      random, session_id 32 нуля), finalizer seal по design §10, проверка
      public_key/short_id; обязательны тест captured ClientHello + HMAC и
      негативный тест: чужой самоподписанный сертификат/неверный ключ
      отклоняются (blocked by: T1.1).
- [x] `T1.3` Trojan TLS: SHA224 handshake, request, mock-сервер тест
      (blocked by: T0.1).
- [x] `T1.4` Shadowsocks classic AEAD (aes-128/256-gcm,
      chacha20-ietf-poly1305): EVP_BytesToKey, HKDF-SHA1, chunk-кодек,
      независимый known-answer вектор + mock-сервер; `plugin=` и SS2022 —
      явная ошибка (blocked by: T0.1).
- [x] `T1.5` Hysteria2: QUIC/h3 на quinn/h3/rustls-ring, без aws-lc и
      вендоринга; `/auth` + `/tcp` CONNECT, varint, padding, `Hysteria-CC-RX`,
      `sni`/`insecure`, корни `nfqws2-tls-roots`, `mport` port hopping,
      `obfs=salamander`+`obfs-password` (неизвестный obfs — явная ошибка);
      unit/loopback тест (blocked by: T0.1).

## 2. Панель и модули (поток C: `rust/panel/**`, сборка/фид; поток D: `frontend/**`)
- [x] `T2.1` (C) `rust/panel/src/proxy.rs`: API по design §7 — CRUD
      `/api/proxy/connections`, `/api/proxy/import`, `/api/proxy/active`,
      `/api/proxy/status`, `/api/proxy/apply`, `/api/proxy/subscriptions*`;
      конфиг/подписки 0600 атомарно, маскирование секретов и URL, лимиты
      fetch design §10 (2 MiB, 15 с, max 3 редиректа, только http/https),
      перезапуск `n2s-proxy` при изменениях; тесты API в tempdir.
- [x] `T2.2` (C) модуль `proxy` в `modules/registry.rs`: Binary,
      `feed_package: Some("nfqws2-strategy-proxy")` (единственный источник),
      `binary: Some("n2s-proxy")`, `version_args: Some(&["--version"])`,
      `version_parser` для `n2s-proxy <ver>`, daemon; тесты реестра.
- [x] `T2.3` (C) сборка/фид: `scripts/build-rust-compact.sh` собирает
      `nfqws2-proxy`; `scripts/build-compact-feed.py` пакует
      `nfqws2-strategy-proxy` с SHA-256 пином; `scripts/test-compact-feed.py`
      проверяет наличие proxy и отсутствие mihomo.
- [x] `T2.4` (C) удалить `rust/mihomo/**`, `rust/panel/src/mihomo.rs`,
      `/api/mihomo/*`, зависимость `nfqws2-mihomo`, тесты/фикстуры mihomo
      заменить на proxy/нейтральные; конвертеры не переносить, данные
      `<data>/mihomo/*` не трогать (blocked by: T2.1, T2.2, T2.3).
- [x] `T2.5` (D) UI `/proxy` «Прокси-подключения»: статус, список, добавление
      URI, импорт, подписки (add/refresh/delete), активный, удаление,
      loading/empty/error, 375/768/1280 без overflow, keyboard/a11y;
      компонентные тесты с mock fetch (blocked by: контракт design §7 —
      не ждёт кода панели).

## 3. Маршрутизация и доктор
- [x] `T3.1` (B) `awg-rules`: `route: "proxy"` (без tunnel_id, `direction()`
      не tunnel), `Target::Proxy`/`PROXY_*`/`proxy_hooks` вместо
      `Mihomo*`, mark `0x00080000`; nft `inet n2s_proxy`
      (prerouting+output, только TCP, tproxy :7893), ip rule pref 70 lookup
      17841, local default route table 17841 v4/v6; реальный
      apply/verify/rollback/inventory; fake-router тесты и тест конфликта
      марок (blocked by: —).
- [x] `T3.2` (E) доктор/автоприменение: проверка proxy-модуля/процесса/порта
      и nft/ip rule/local route для зон `route: "proxy"`, автолечение,
      авто-apply сохранённой proxy-маршрутизации при старте/изменении/таймере;
      тесты (blocked by: T2.1, T2.2, T3.1).
- [x] `T3.3` (D) цель `proxy` в UI правил зон (blocked by: T3.1).

## 4. Чистка Go-хвостов
- [x] `T4.1` `rg` аудит `mihomo` в `rust/ scripts/ packaging/`, удалить живые
      зависимости/non-Rust пакеты; тест/скрипт-инвариант; VPS-bootstrap не
      менять — эскалация `agents/escalations/E-vps-awgtun-bootstrap.md`
      (blocked by: T2.4).

## 5. Проверка и релиз
- [x] `T5.1` хост-сборка и mipsel-musl cross-build `n2s-proxy`, проверка ELF
      (нет Go/CGO/aws-lc/BoringSSL), размер <12 MiB и idle RSS <24 MiB;
      `scripts/agent/check.sh --fast` (blocked by: T0–T3).
- [ ] `T5.2` полный `scripts/agent/check.sh`, compact-пакет, тесты фида
      (blocked by: T0–T4).
- [x] `T5.3` доки: `openspec/design/*`, `CHANGELOG.md`, ADR,
      `PROJECT.md`, `docs/` (blocked by: T0–T4).
- [ ] `T5.4` лаборатория: установка пакета, запуск `n2s-proxy`, SOCKS/TPROXY,
      маршрутизация протоколов, evidence `agents/evidence/rust-multiprotocol.json`;
      живой роутер — отдельная owner-gated проверка после сборки пакета
      (blocked by: T5.1).
- [ ] `T5.5` Gate #1 (`reviews/analyze-*.md`) до кода; Gate #2
      (`reviews/review-*.md`) после кода; PR в `n2s` (blocked by: всё).
