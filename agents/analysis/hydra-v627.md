# Анализ APK Hydra-v627 (Hydra-v627.apk, ~48.6 МБ)

**Источник:** `/root/.t3/userdata/attachments/mcp-c935f71d-5d94-4c7b-9638-66d5f5f3ef0f-35f3c228-62f7-43ba-b50b-4e2f041cf580-apk.apk`
**Распаковано:** `/mnt/data/caches/apk-hydra-analysis/` (только unzip, не запускалось ничего из APK)
**Цель:** выявить механики обхода (WARP, DNS, DPI/ТСПУ, блоклисты, авто-установка) и способы переноса в Rust-панель `nfqws2-strategy` (Keenetic/OpenWrt, 256 МБ ОЗУ).

---

## 1. Состав APK

| Компонент | Путь | Размер | Назначение |
|---|---|---|---|
| DEX #1 | `classes.dex` | 13.5 МБ | основной байткод (Compose UI + ресурсы) |
| DEX #2 | `classes2.dex` | 5.5 МБ | бизнес-логика `app/hydra/*` |
| Нативная библиотека | `lib/arm64-v8a/libgojni.so` | 17.8 МБ | Go mobile (c-shared), движок обхода |
| Нативная библиотека | `lib/armeabi-v7a/libgojni.so` | 24.7 МБ | то же, 32-bit |
| Нативная библиотека | `lib/*/libandroidx.graphics.path.so` | ~10 КБ | Compose graphics |
| Ресурсы | `resources.arsc` | 580 КБ | скомпилированные ресурсы |
| Манифест | `AndroidManifest.xml` | 12.5 КБ | бинарный XML (не распарсен без aapt) |
| Assety хостов | `assets/gh_eu.hosts` | 26.0 КБ | блоклист/переадресация 4pda + ИИ (регион EU) |
| Assety хостов | `assets/gh_ru.hosts` | 22.2 КБ | то же, регион RU |
| Assety хостов | `assets/gh_us.hosts` | 22.4 КБ | то же, регион US |
| WARP сиды | `assets/priors.json` | 5.6 КБ | сиды WARP/MASQUE по МКС/сети |
| Kotlin metadata | `kotlin/`, `kotlin-tooling-metadata.json` | — | отладочная метаданные |

META-INF содержит только версии библиотек (androidx, kotlinx coroutines), никаких движков.

**Нет в APK:** `sing-box`, `mihomo`, `clash`, `xray` как отдельные бинари/ассеты. Движок инлайнится в `libgojni.so`.

### libgojni.so — какой движок внутри

По строкам (`strings libgojni.so | grep`):

- `dep github.com/inipew/usque v1.3.1` — MASQUE (HTTP/3 CONNECT-IP) туннель.
- `dep github.com/sagernet/gvisor v0.0.0-20250811.0-sing-box-mod.1` — стек sing-box (gvisor/netstack).
- `dep github.com/sagernet/quic-go v0.59.0-sing-box-mod.4` — QUIC/HTTP3.
- `dep golang.zx2c4.com/wireguard v0.0.0-...` — WireGuard.
- `_cgoexp_..._proxymobile__FinalizeSlotAmnezia`, `_proxymobile__ImportWireguardConfig` — **AmneziaWG** (обфусцированный WG).
- `build -tags=usque`, `GOOS=android`, `GOARCH=arm64` — сборка под Android, тэг `usque`.
- Символы `hydra/core.*` — модуль `hydra/core` (собственное ядро).
- `TUN device:`, `connect-ip:`, `socks`, `route`, `rule`, `FindRoute`, `checkRedirect` — TUN-интерфейс, connect-ip (MASQUE), SOCKS, маршрутизация.
- `Failed to write packets to TUN device`, `Failed to read packet from TUN device` — пользовательский TUN-стек.

**Вывод:** движок — собственное `hydra/core` на базе sing-box (gvisor) + MASQUE + WireGuard + AmneziaWG, работающее через TUN. sing-box/mihomo/clash как отдельных компонентов **нет**. В панель это переносится как «собственное Rust-ядро через TUN», а не бинарь sing-box.

### assets/gh_*.hosts — что это

Формат `geohide.ru`: `IP domain` (например `143.20.64.55 4pda.to`), комментарий `# Последнее обновление: 14.10.2026`. Это **переадресация/блоклист хостов** на свой прокси-шлюз (гео- hide). Содержит:
- 4pda: `4pda.ru`, `4pda.to`, `4pda.ws`, `app.4pda.to`, `appbk.4pda.to`, `cdn.4pda.to`, `s.4pda.to`, `www.4pda.to` (+ в dex: `app.4pda.to=127.0.0.1` — локальная заглушка).
- ИИ: `chatgpt.com`, `claude.ai/claude.com`, `anthropic.com`, `api.anthropic.com`, `api.claude.ai`, `api.openai.com`, `auth.openai.com`, `grok.com`, `api.x.ai`, `gemini.google.com`, `youtube` (revanced/вanced пакеты).
- Supercell (игры).

Все три файла идентичны по структуре, differ только набором IP (регион EU/RU/US). Всего строк: eu=780, ru=643, us=643 (по строкам с IP).

### assets/priors.json — что это

Ключи по МКС/сети: `cell:25099`, `cell:25001`, `wifi:*`, `cell:25002`, `cell:25020`, `default`, `eth:*`. Каждый ключ содержит:
- `seeds` — WARP-сиды формата `wg/<IP>:2408/<proto>` (`h3`, `plain`, `s3`, `q3`, `v4`, `j4`, `auto`) и `h3/162.159.198.1/...g:consumer-masque.cloudflareclient.com:...` (MASQUE).
- `colos` — `AMS`, `HEL`, `FRA`, `ARN` (Cloudflare коллокации).

Это **база сидов для авто-подбора WARP-эндпоинта** в зависимости от сети оператора/Wi-Fi. Используется `WarpPoolManager` для ротации.

---

## 2. Kotlin/Java механики (classes2.dex)

Пакет `app.hydra`. Классы верхнего уровня (как в dex):

`AccountController`, `AccountControllerKt`, `AdvancedScreensKt`, `AiDns`, `AiDnsScreenKt`, `AppItem`, `AppPickerKt`, `AppPreset`, `AppsScreenKt`, `BackupIO`, `BootReceiver`, `ComposableSingletons`, `Dest`, `DiagCheck`, `DiagExtraKt`, `DiagnosticsKt`, `DiagnosticsScreenKt`, `DiagResult`, `DiagScreenKt`, `DoctorKt`, `Ext`, `Finding`, `HeadSpec`, `HeroMode`, `HomeScreenKt`, `HydraApp`, `HydraHeroKt`, `HydraTileService`, `HydraVpnService`, `Inc`, `IncidentReportKt`, `LocalDnsServer`, `MainActivity`, `MainActivityKt`, `NetworkWake`, `NetworkWakeReceiver`, `Prefs`, `Priors`, `R`, `RootDpi`, `RootDpiScreenKt`, `RootHelper`, `RootHosts`, `Sess`, `SocksBridge`, `SpecialWarpScreenKt`, `StatusCodesKt`, `StepState`, `Support`, `SupportKt`, `SystemInfoKt`, `Telemetry`, `TgBridgeKt`, `ThemeKt`, `TvHelp`, `UiKt`, `UpdateChecker`, `VpnController`, `VpnControllerKt`, `WarpPoolHolder`, `WarpPoolManager`.

### 2.1 WARP — регистрация и ротация

**Регистрация WARP:** `AccountController.register` / `registerViaCellular` / `registerWg` / `ensureAll` / `ensureWg2`.
- Endpoint: `api.cloudflareclient.com` (версия `v0a1922` — строка `api.cloudflareclient.com:443:`).
- Регистрация через `curl` (аналог нашей панели — см. §4).
- Ключи: генерация WireGuard keypair (`peers::pair` в нашей панели), TOS accept, модель `Keenetic`, тип `Android`.

**Авто-ротация WARP:** `WarpPoolManager` + `WarpPoolHolder` + `SpecialWarpScreenKt`.
- Сиды берутся из `assets/priors.json` (`WarpPoolHolder` → `Priors`).
- Ротация по коллокациям (`colos`: AMS/HEL/FRA/ARN) и по сети (`cell:*`, `wifi:*`, `eth:*`).
- Поля `blockedColos`, `blockedStreak`, `colo_block`, `colo_reset`, `allowColos`, `coloAllowed`, `colo_hint`, `colo_title` — отслеживание заблокированных коллокаций и переключение на working.
- `conn_endpoint`, `conn_endpoint_hint`, `conn_endpoint_sub` — текущий endpoint WARP.

### 2.2 DNS (DoH/DoT, зашифрованный DNS)

`AiDns` + `AiDnsScreenKt` + `LocalDnsServer`.
- Endpoints DoH/DoT (строки из dex):
  - `https://api.bezshansov.ru:8443/dns-query`
  - `https://api.magicdns.ru/dns-query`
  - `https://dns.magicdns.ru:8443/dns-query`
  - `https://cf.dns-ai.ru/dns-query`
  - `https://api.magicinfo.art:8443/dns-query`
  - `https://dns.malw.link/dns-query`
  - `https://dns.wlrus.cfd/dns-query`
  - `https://cloudflare-dns.com/dns-query`
  - `https://cloudflare.com/cdn-cgi/trace`
- `dohUrl`, `dns_server`, `dns_default`, `dns_hint`, `dns_note`, `applyPrivateDns`, `clearOurPrivateDns`, `disablePrivateDns`, `addDnsServer`.
- `android.settings.PRIVATE_DNS_SETTINGS` — переход к системным настройкам Private DNS.
- `ai_dns_on`, `ai_dns_prov`, `aiDnsProvider`, `aiDnsServices`, `ai_dns_svc`, `aiDnsCache`, `ai_dns_cache` — кэш AI-DNS.
- `application/dns-json`, `application/dns-message` — форматы DoH.
- Блоклист AI: `BLOCK=/data/local/tmp/hydra-aidns-block.txt`.

`ai_dns` — отдельный переключатель DNS для ИИ-сервисов (ChatGPT/Claude/Grok/Gemini) через зашифрованный DNS своих провайдеров (bezshansov.ru, magicdns.ru, cf.dns-ai.ru).

### 2.3 Обход DPI / ТСПУ (nfqws2-аналог)

`SocksBridge` + `HydraVpnService` + `RootHelper`:
- `/bin/nfqws2-ctl` — управление nfqws2 (встроенный бинарь/скрипт, см. строку в dex).
- `nfqws2-android`, `nfqws2-android-ext` — обёртки над nfqws2.
- `SOCKS5` — lokalный SOCKS-мост (`SocksBridge`).
- iptables/nft:
  - `iptables -A HYDRA_KS -o lo -j ACCEPT`
  - `iptables -D OUTPUT -j HYDRA_KS`, `iptables -F HYDRA_KS`, `iptables -N HYDRA_KS`, `iptables -I OUTPUT -j HYDRA_KS`
  - `iptables -t nat -A HYDRA_DNS -p tcp --dport 53 -j REDIRECT --to-ports ...` (перехват DNS)
  - `iptables -t nat -A HYDRA_DNS -p udp --dport 53 -j REDIRECT --to-ports ...`
  - `nft delete table inet hydra_ks`
- `enableKillSwitchIptables`, `enableKillSwitchNft`, `disableKillSwitch`, `getKillSwitch`, `setKillSwitch`, `killSwitch` — kill-switch (блокировка всего трафика вне туннеля).
- `diag_warp`, `diag_warp_on`, `diag_warp_off`, `diag_tunnel_off`, `diag_reset_tunnel`, `diag_reset_soft`, `diag_reset_hard`, `diag_reset_root`, `diag_reset_full` — диагностика/сброс туннеля.
- `boostTun`, `closeTun` — управление TUN.
- `QUIC_BLOCK:`, `addQuicBlock`, `clearQuicBlocks` — блокировка QUIC (форсирование TCP/HTTP1 для обхода DPI на QUIC).
- `chk_masque` — проверка MASQUE.

### 2.4 Блокировка рекламы / 4pda / ИИ

- `domains4pda` — домены 4pda.
- `app.4pda.to=127.0.0.1` — перенаправление 4pda на localhost (заглушка/блок).
- `adblock`-подобные строки: `block`, `blocked`, `BLOCKED`, `blocker`, `blocking`, `blockMarkers`, `blockWatchers`, `banner_blocked_text`, `banner_blocked_title`, `calculateThresholdForBlock`, `dc_blocked`, `diag_dc_blocked`.
- ИИ-домены в `assets/gh_*.hosts` и dex: `chatgpt.com`, `claude.ai`, `anthropic.com`, `api.openai.com`, `grok.com`, `api.x.ai`, `gemini.google.com`, `youtube` (`com.google.android.youtube`, `com.vanced.android.youtube`, `app.revanced.android.youtube`).
- `ChatGPT/Claude`, `ChatGPT/Claude/Grok/Gemini` — категории обхода ИИ.

### 2.5 Авто-установка компонентов

`UpdateChecker`:
- `https://api.github.com/repos/Internet-Helper/GeoHideDNS/contents/hosts` — загрузка hosts-списка (гео-хайд).
- `https://api.github.com/repos/evgehae/Hydra/contents/dns-providers.json` — DNS-провайдеры.
- `https://api.github.com/repos/evgehae/Hydra/contents/priors.json` — обновление `priors.json`.
- `browser_download_url`, `download_url`, `apkUrl`, `apkName`, `downloadApk`, `downloadDir`, `DIRECTORY_DOWNLOADS`, `canRequestInstall`, `canRequestPackageInstalls`, `ACTION_INSTALL_PROFILE` — авто-скачивание и установка APK (компонентов/движка) из GitHub Releases.
- `application/vnd.github.raw`, `application/vnd.github` — GitHub API media types.

`Priors` — чтение/запись `assets/priors.json` (обновление сидов).

### 2.6 Прочие механики

- `Telemetry` — телеметрия.
- `TgBridgeKt` — мост в Telegram (уведомления).
- `RootHelper`, `RootHosts`, `RootDpi` — root-операции (запись /etc/hosts, iptables, nfqws2).
- `BootReceiver`, `NetworkWakeReceiver` — автозапуск при загрузке/сети.
- `HydraTileService` — быстрая плитка (Quick Settings).
- `DoctorKt`, `DiagnosticsScreenKt` — doctor/диагностика.
- `CustomEndpointStrategies`, `customEndpoint`, `editEndpoint` — кастомные эндпоинты/стратегии.
- `amnezia`, `amnezia_quic`, `amnezia_stun`, `AmneziaWG`, `deleteWireguardConfig`, `importWireguardConfig`, `exportWireguardConfig` — AmneziaWG.

---

## 3. Извлечённые списки

Созданы в `/mnt/data/caches/apk-hydra-analysis/` (уже извлечены из APK):

| Файл | Содержимое |
|---|---|
| `assets/gh_eu.hosts` | хосты гео-хайда регион EU (780 строк) |
| `assets/gh_ru.hosts` | хосты гео-хайда регион RU (643 строки) |
| `assets/gh_us.hosts` | хосты гео-хайда регион US (643 строки) |
| `assets/priors.json` | WARP-сиды по МКС/сети (как есть) |

Приватных ключей/токенов в APK не найдено (строки вроде `fcm_token=""` пустые, Secret-значений отсутствуют).

---

## 4. Маппинг на нашу панель `nfqws2-strategy`

Исходная база: `/mnt/data/n2s-lab/src` (Rust-only, 27 крейтов, 256 МБ ОЗУ).

### Уже есть (переиспользовать как есть)

| Механика Hydra | Наше решение | Путь |
|---|---|---|
| WARP регистрация (Cloudflare API `v0a1922/reg`, WG keypair, config) | `WarpEnrollment` + curl-регистрация | `rust/awg-profile/src/warp.rs`, `rust/panel/src/awg_profiles/warp.rs` |
| DNS-сервер (локальный, nfqueue) | `nfqws2-dns`, `dnsserver` | `rust/dns/`, `rust/panel/src/dnsserver/` |
| Geo (geosite/geoip списки) | `nfqws2-geo` | `rust/geo/` |
| NFQUEUE/DPI-обход (nfqws2) | nfqws2 (`/bin/nfqws2-ctl`) | `rust/panel/src/engine.rs` (`/api/nfqws2/...`) |
| Kill-switch iptables/nft | в engine/lifecycle | `rust/panel/src/engine.rs` |
| СOCKS5 мост | `socks5` | `rust/panel/src/socks5/` |
| Авто-установка модулей из фида | `modules` + `packages` | `rust/panel/src/modules/`, `rust/panel/src/packages.rs` |
| Реестр модулей (Binary/Package) | `Module` реестр | `rust/panel/src/modules/registry.rs` |
| Обновление панели (semver + фид) | `update` | `rust/panel/src/update.rs` |
| AmneziaWG | `awgtun-cli` (Rust) | `rust/awg-engine/`, реестр `awgtun-cli` |

### Нет (надо добавить — минимально)

| Механика Hydra | Оценка | Путь реализации (без новых зависимостей) |
|---|---|---|
| **WARP-пул с авто-ротацией** по коллокациям/сети (`priors.json`) | Средняя | Новый модуль `warp-pool`: читает `priors.json` (seeds/colos), выбирает эндпоинт по МКС/Wi-Fi, ротирует при `blockedColos`/`blockedStreak` (таймер/ошибка). Переиспользовать `WarpEnrollment` + `warp.rs`. В реестр модулей добавить `warp-pool` (Package, `nfqws2-strategy-warp-pool`). |
| **AI-DNS** (DoH/DoT к bezshansov/magicdns/cf.dns-ai для chatgpt/claude/grok/gemini) | Низкая | Расширить `dnsserver`: upstream DoH по списку доменов (AI-категория), `applyPrivateDns`/system DoT. keine новые зависимости (reqwest уже есть). |
| **Блоклист рекламы/4pda/ИИ** (`gh_*.hosts`, `app.4pda.to=127.0.0.1`) | Низкая | Загружать `hosts` из GitHub (`Internet-Helper/GeoHideDNS/contents/hosts`) в `geo` или отдельный `blocklist`-модуль, раздавать через `dnsserver`/nfqueue redirect. |
| **Авто-установка компонентов из GitHub Releases** (APK/движок) | Средняя | `UpdateChecker` → `update`/`packages`: `browser_download_url` → скачивание в `DIRECTORY_DOWNLOADS`, установка через `opkg/apk`. На роутере — фид пакетов (уже есть `packages.rs`). APK-установка на роутер не нужна (это Android-only). |
| **SOCKS5-мост** (`SocksBridge`) | Уже есть | `rust/panel/src/socks5/` — использовать как есть. |
| **QUIC-блокировка** (`QUIC_BLOCK`) | Низкая | nfqws2/iptables правило блокировки UDP 443 (QUIC) — в `engine.rs`/`bypass.rs`. |
| **MASQUE/connect-ip** (движок) | Высокая (опционально) | `libgojni.so` — Go-бинарник. В Rust-панели нельзя (Rust-only). Требует внешнего бинаря — запрещено правилами. **Не переносить.** |

### Протокольные ядра (meow-rs/shoes/unbihex)

В APK своих ядер meow-rs/shoes/unbihex **нет** — используется sing-box/gvisor + propria `hydra/core`. В нашей панели ядра подключаются через реестр модулей (`ModuleKind.Binary`/`Package`, `feed_package`, `release_asset`). Новые зависимости не нужны — достаточно добавить запись в `REGISTRY` для `warp-pool`/`blocklist`. Внешние бинарники не-Rust запрещены (`docs/goal.md` §2, `PROJECT.md` §2), поэтому sing-box/MASQUE как бинарник не подходит.

---

## 5. Оценка объёма работ (по механикам)

| Механика | Срок (человек-дни) | Сложность | Зависимости |
|---|---|---|---|
| WARP-пул + ротация (priors.json) | 3–5 | средняя | `warp.rs`, `geo` (MCC), `modules/registry` |
| AI-DNS (DoH/DoT upstream) | 2–3 | низкая | `dnsserver`, `reqwest` |
| Блоклист 4pда/ИИ (hosts из GitHub) | 2–3 | низкая | `geo`/`dnsserver`, `packages` (fetch) |
| Авто-установка из фида (пакеты, не APK) | 1–2 | низкая | `packages.rs`, `modules/install.rs` (есть) |
| QUIC-блокировка | 0.5–1 | низкая | `engine.rs` iptables |
| MASQUE ядро (внешний бинарн) | — | — | **невозможно** (Rust-only, запрещено) |

**Итого по переносу:** ~8–14 человек-дней для трёх главных механик (WARP-пул, AI-DNS, блоклисты) без новых зависимостей.

---

## 6. Резюме (для владельца)

Главные механики Hydra:
1. **WARP с авто-ротацией** — пул сидов из `assets/priors.json` по МКС/сети и коллокациям (AMS/HEL/FRA/ARN), ротация при блокировке коллокации; регистрация через `api.cloudflareclient.com/v0a1922/reg`.
2. **Зашифрованный DNS (AI-DNS)** — DoH к bezshansov.ru, magicdns.ru, cf.dns-ai.ru, malw.link, wlrus.cfd для ИИ-сервисов (ChatGPT/Claude/Grok/Gemini).
3. **Обход DPI/ТСПУ** — nfqws2 через `/bin/nfqws2-ctl`, iptables/nft цепочки `HYDRA_KS` (kill-switch) и `HYDRA_DNS` (redirect 53), SOCKS5-мост, блокировка QUIC.
4. **Блоклисты/переадресация** — `assets/gh_*.hosts` (4pda, ИИ, YouTube, Supercell) + `app.4pda.to=127.0.0.1`.
5. **Авто-обновление** — GitHub Releases/Contents (GeoHideDNS hosts, Hydra dns-providers.json, priors.json, APK).
6. **Движок** — собственное `hydra/core` на sing-box/gvisor + MASQUE + WireGuard + AmneziaWG через TUN (`libgojni.so`, `-tags=usque`). sing-box/mihomo/clash как отдельных бинарей нет.

**Что брать в панель:** WARP-пул (ротация по priors.json), AI-DNSupstream, блоклисты 4pda/ИИ, авто-обновление списков из фида. **Уже есть:** WARP-регистрация, DNS-сервер, geo, nfqws2, SOCKS5, реестр модулей, установка из фида, kill-switch. **Не брать:** MASQUE/TUN-ядро (Go-бинарн, Rust-only запрещает).

Отчёт сохранён: `/mnt/data/n2s-lab/src/agents/analysis/hydra-v627.md`. В git не коммитилось.

Не проверено: бинарный `AndroidManifest.xml` (не распарсен без aapt), точная логика ротации (только строки, без дизассемблера), поведение `libgojni.so` в рантайме.
