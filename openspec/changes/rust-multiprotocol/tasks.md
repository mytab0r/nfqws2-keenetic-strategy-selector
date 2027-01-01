# Tasks: rust-multiprotocol

## 0. Каркас
- [ ] `rust/proxy` крейт (`nfqws2-proxy`, bin `n2s-proxy`): workspace member,
      зависимости ring/rustls, CLI `check`/`run`, config `<data>/proxy.json`,
      URI-парсеры vless/trojan/ss/hy2 с маскированием секретов (blocked by: —).
- [ ] SOCKS5 + HTTP CONNECT inbound на loopback, TPROXY inbound (TCP,
      SO_ORIGINAL_DST), выбор активного подключения, state-файл (blocked by: 0).

## 1. Протоколы
- [ ] VLESS TCP+TLS: UUID, request/response кодек, тест с mock-сервером
      (blocked by: 0).
- [ ] VLESS REALITY: shaped-rustls ClientHello + auth seal/open, проверка
      public_key/short_id, тест ClientHello и loopback (blocked by: VLESS).
- [ ] Trojan TLS: SHA224 handshake, request/response, mock-сервер тест
      (blocked by: 0).
- [ ] Shadowsocks classic AEAD (aes-128/256-gcm, chacha20-ietf-poly1305):
      EVP_BytesToKey, HKDF-SHA1, chunk-кодек, mock-сервер тест (blocked by: 0).
- [ ] Hysteria2 (QUIC/h3): auth, /tcp CONNECT, varint, padding, port hopping,
      TLS (sni/insecure), ring-only; unit/mock тест (blocked by: 0).

## 2. Панель и модули
- [ ] `rust/panel/src/proxy.rs`: CRUD `/api/proxy/connections`, import URI/
      подписка, active, status, apply; атомарная запись 0600, маскирование,
      перезапуск `n2s-proxy`; тесты (blocked by: 0).
- [ ] Модуль `proxy` в `modules/registry.rs`, install/update/enabled/daemon,
      сборка в `build-rust-compact.sh` и `build-compact-feed.py`, тест
      реестра/фида (blocked by: 0).
- [ ] UI «Подключения» (список/добавление/URI/подписка/активный/статус/
      ошибки, loading/empty/error, 375/768/1280, тесты) (blocked by: API).
- [ ] Удалить `rust/mihomo`, `rust/panel/src/mihomo.rs`, `/api/mihomo/*`,
      зависимость панели; перенести нужные конвертеры/тесты или удалить
      (blocked by: API/UI).

## 3. Маршрутизация и доктор
- [ ] `awg-rules`: route `proxy`, `Target::Proxy`/`PROXY_*` (7893, mark,
      table 17841, pref 70), план/apply/inventory; тесты плана (blocked by: 0).
- [ ] Доктор/панель: проверка proxy-модуля и порта, автолечение, авто-apply
      сохранённой маршрутизации; тесты (blocked by: маршрутизация, модуль).
- [ ] UI/routing: цель `proxy` в правилах зон (blocked by: маршрутизация).

## 4. Чистка Go-хвостов
- [ ] VPS bootstrap AWG: убрать `amneziawg-go`/`awg-quick`, перевести на
      `awgtun-cli`/нативный AWG; тесты (blocked by: 0).
- [ ] `rg` аудит `amneziawg-go|awg-quick|mihomo` в rust/scripts/packaging,
      удалить живые зависимости/non-Rust пакеты; тест/скрипт-инвариант.

## 5. Проверка и релиз
- [ ] Хост-сборка и mipsel-musl cross-build `n2s-proxy` (ring), проверка ELF
      и размера/RSS; `scripts/agent/check.sh --fast` (blocked by: 0–4).
- [ ] Полный `scripts/agent/check.sh`, compact-пакет, тесты фида (blocked by:
      0–4).
- [ ] Доки: `openspec/design/*`, `CHANGELOG.md`, ADR, `PROJECT.md`,
      `docs/` (blocked by: 0–4).
- [ ] Лаборатория/живой роутер: установка пакета, поднятие `n2s-proxy`,
      проверка SOCKS/TPROXY и маршрутизации разных протоколов,
      evidence `agents/evidence/rust-multiprotocol.json` (blocked by: 5).
- [ ] Gate #1 (`reviews/analyze-*.md`) до кода; Gate #2 (`reviews/review-*.md`)
      после кода; PR в `n2s` (blocked by: всё).
