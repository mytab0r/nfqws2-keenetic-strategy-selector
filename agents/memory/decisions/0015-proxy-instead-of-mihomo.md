# ADR 0015: прокси-подключения на Rust в панели (nfqws2-proxy) вместо mihomo/внешних бинарей

Дата: 2027-01-02. Статус: принято.

## Контекст

Панель управляла подключениями через внешний Go-бинарь `mihomo` (`rust/mihomo`,
`rust/panel/src/mihomo.rs`, API `/api/mihomo/*`, цель маршрутизации `Mihomo*`),
конфиг через control API. Это противоречило цели «Rust-only» (AGENTS §4,
docs/goal.md, ADR 0013): не-Rust бинари и пакеты не входят в поставку.
Change `rust-multiprotocol` реализовал крейт `rust/proxy` (`nfqws2-proxy`,
бинар `n2s-proxy`) — чистый Rust-клиент VLESS (TLS/REALITY), Trojan,
Shadowsocks (classic AEAD) и Hysteria2, с входящими SOCKS5/HTTP CONNECT и
TPROXY на 0.0.0.0:7893, панель через API `/api/proxy/*` и файлы состояния
(`proxy.json`/`proxy-state.json`/`proxy-subscriptions.json`, режим 0600).

## Решение

1. Удалена обёртка mihomo: `rust/mihomo`, `rust/panel/src/mihomo.rs`,
   `/api/mihomo/*`, зависимость `nfqws2-mihomo` из панели, фида и сборки.
   Данные `<data>/mihomo/*` не удаляются (read-only архив, не коммитятся в git).
2. Добавлен крейт `nfqws2-proxy` в workspace `rust/` с библиотекой и бинарём
   `n2s-proxy`; TLS через `rustls`/`ring`, REALITY через `shaped-rustls`
   (fixed X25519, session_id, seal session_id), Hysteria2 на `quinn`/`h3`
   + `rustls`-ring (без вендоринга hysteria2, без aws-lc).
3. Модуль `proxy` в `REGISTRY` (`rust/panel/src/modules/registry.rs`):
   `binary: Some("n2s-proxy")`, `feed_package: Some("nfqws2-strategy-proxy")`,
   `version_args: Some(&["--version"])`, парсер `n2s-proxy <ver>`.
4. Маршрутизация `route: "proxy"` в `rust/awg-rules`: цель `Target::Proxy`
   без `tunnel_id`; nft `inet n2s_proxy` (prerouting + output, TCP), tproxy
   :7893, `ip rule` pref 70 lookup 17841, `ip route add local default dev lo
   table 17841` (v4/v6), mark `0x00080000`.
5. UI страница `/proxy` «Прокси-подключения» (список, URI, подписки, активное,
   ошибки).

## Последствия (положительные)

- Поставка панели — только Rust (кроме `nfqws2`, используемого как есть).
- Нет Go-драйверов/бинарников mihomo в фиде, релизе и установке.
- Секреты (UUID, пароли, ключи, URL подписок) маскируются (`***`) в API,
  конфиги 0600, TLS-верификация по умолчанию.

## Ограничения / известные проблемы

- REALITY не проверен против живого Xray-сервера (требуется стенд/лаба).
- Hysteria2: нет UDP relay, pinSHA256, per-packet hopping; только TCP через
  raw QUIC bidi stream.
- Shadowsocks: SS2022 и `plugin=` не поддерживаются (явная ошибка).
- Trojan: UDP ASSERT не поддерживается (CONNECT TCP только).
- VPS-bootstrap AWG (`amneziawg-go`/`awg-quick`) не меняется — эскалация
  `E-vps-awgtun-bootstrap` остаётся OPEN.
- Размер бинаря < 12 MiB и RSS idle < 24 MiB замеряются в evidence при
  лабораторной проверке (T5.4).

## Проверка

Юнит-тесты протоколов в `rust/proxy/src/protocols/*` (known-answer векторы,
мок-серверы, негативные тесты REALITY/SS/Trojan), тесты API панели в
`rust/panel/src/proxy.rs`, тест реестра (`registry_contains_proxy_module`),
`scripts/agent/check.sh --fast` / полный, cross-sборка под mipsel-musl (T0.2).
Живой роутер — отдельная owner-gated проверка после сборки пакета.
