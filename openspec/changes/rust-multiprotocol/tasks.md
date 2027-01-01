# Tasks: rust-multiprotocol

## 0. Каркас
- [ ] `rust/proxy` крейт (`nfqws2-proxy`, bin `n2s-proxy`): workspace member,
      зависимости ring/rustls/shaped-rustls/quinn/h3, CLI `check`/`run`,
      config `<data>/proxy.json`, URI-парсеры vless/trojan/ss/hy2 с
      маскированием секретов; сразу `cargo check -p nfqws2-proxy --target
      mipsel-unknown-linux-musl` (build-std nightly-2026-07-11) — красный
      mipsel блокирует change (blocked by: —).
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
- [ ] Hysteria2 (QUIC/h3 на quinn/h3/rustls-ring, без вендоринга и aws-lc):
      auth, /tcp CONNECT, varint, padding, port hopping, TLS (sni/insecure,
      корни `nfqws2-tls-roots`); unit/mock тест (blocked by: 0).

## 2. Панель и модули
- [ ] Поток C: `rust/panel/src/proxy.rs`: CRUD `/api/proxy/connections`, import URI/
      подписка, active, status, apply по контракту design §7; атомарная
      запись 0600, маскирование, перезапуск `n2s-proxy`; тесты (blocked by: 0).
- [ ] Поток C: модуль `proxy` в `modules/registry.rs`, install/update/enabled/daemon,
      сборка в `build-rust-compact.sh` и `build-compact-feed.py`, тест
      реестра/фида (blocked by: 0).
- [ ] Поток D: UI «Подключения» (список/добавление/URI/подписка/активный/статус/
      ошибки, loading/empty/error, 375/768/1280, тесты) (blocked by: API).
- [ ] Поток C: удалить `rust/mihomo/**`, `rust/panel/src/mihomo.rs`,
      `/api/mihomo/*`, зависимость панели и их тесты; конвертеры не
      переносить (design §8); фикстуры `mihomo` в тестах модулей заменить
      на нейтральные/`proxy` (blocked by: API/UI).

## 3. Маршрутизация и доктор
- [ ] Поток B: `awg-rules`: route `proxy`, `Target::Proxy`/`PROXY_*` (7893,
      mark, table 17841, pref 70), план **и реальный apply-слой** (установка/
      снятие nft-таблицы `n2s_proxy` и ip rule), inventory; тесты плана и
      команд apply (blocked by: 0).
- [ ] Поток B/C: доктор/панель: проверка proxy-модуля/порта и nft/ip rule для
      зон `route: proxy`, автолечение, авто-apply сохранённой маршрутизации;
      тесты (blocked by: маршрутизация, модуль).
- [ ] UI/routing: цель `proxy` в правилах зон (blocked by: маршрутизация).

## 4. Чистка Go-хвостов
- [ ] Поток B: VPS bootstrap AWG в `rust/awg-profile/src/deploy/bootstrap.rs`:
      убрать пробы/запуск `amneziawg-go`/`awg-quick` (legacy `internal/**`
      не редактировать), перевести на `awgtun-cli`/нативный AWG; тесты
      (blocked by: 0).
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
