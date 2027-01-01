# Delta spec: proxy

## ADDED Requirements

### Requirement: Rust-only multi-protocol proxy
Крейт `nfqws2-proxy` предоставляет бинарь `n2s-proxy`, реализованный на Rust
без Go, BoringSSL и aws-lc. Он поддерживает подключения VLESS (TLS и
REALITY), Trojan, Shadowsocks (AEAD) и Hysteria2, принимает входящие
SOCKS5/HTTP CONNECT на loopback и прозрачный TCP TPROXY на 0.0.0.0:7893.

#### Scenario: подключение через активное подключение
- **WHEN** SOCKS5-клиент подключается к `127.0.0.1:7890` и выбирает `target`
- **THEN** `n2s-proxy` открывает поток к серверу активного подключения по его
  протоколу и пересылает данные без буферизации всего потока

#### Scenario: ошибка протокола не раскрывает секрет
- **WHEN** сервер отклонил авторизацию или не отвечает
- **THEN** статус содержит понятную ошибку без UUID/пароля/ключа

### Requirement: панель управляет подключениями
Панель предоставляет `/api/proxy/connections` (CRUD), `/api/proxy/import`
(список URI/base64), `/api/proxy/subscriptions` (CRUD + refresh),
`/api/proxy/active`, `/api/proxy/status`, `/api/proxy/apply`, хранит конфиг в
`<data>/proxy.json` (0600) и маскирует секреты в ответах. Подписки: только
http(s), лимит 2 MiB, таймаут 15 с, максимум 3 редиректа, URL маскируется. UI
`/proxy` «Прокси-подключения» показывает список, добавление по URI/подписке,
активное подключение и ошибки.

#### Scenario: добавление подключения по URI
- **WHEN** пользователь отправляет `vless://…`/`trojan://…`/`ss://…`/`hy2://…`
- **THEN** подключение сохраняется, появляется в списке и может быть выбрано
  активным; секреты не возвращаются в API в открытом виде

### Requirement: модуль proxy в реестре
`proxy` присутствует в `/api/modules` как устанавливаемый/обновляемый/
включаемый модуль; сборка compact-фида содержит `n2s-proxy`; отсутствие
внешнего `mihomo` не ломает панель.

#### Scenario: чистый роутер
- **WHEN** бинарь `n2s-proxy` отсутствует
- **THEN** `/api/modules` показывает `proxy` как `absent` и предлагает
  установку из фида/ресурсов сборки

### Requirement: маршрутизация в proxy
`awg-rules` поддерживает цель `proxy`: домены/IP-правила направляют трафик в
TPROXY 7893 через nft/ip rule (mark 0x00080000, table 17841, pref 70);
сохранённые правила применяются автоматически, доктор лечит расхождения.

#### Scenario: зона с route proxy
- **WHEN** зона имеет `route: "proxy"`
- **THEN** план и применение создают nft/ip rule на 7893 и не зависят от
  внешнего бинаря mihomo

### Requirement: отсутствие non-Rust хвостов в поставке панели
В поставке панели и компакт-фиде нет Go-бинаря `mihomo` и non-Rust пакетов;
`/api/mihomo/*` и `rust/mihomo` удалены. VPS-bootstrap AWG
(`amneziawg-go`/`awg-quick`) в этом change не меняется и отслеживается
эскалацией `E-vps-awgtun-bootstrap`.
