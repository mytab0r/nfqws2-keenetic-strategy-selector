# universal-proxy-config 1.3.1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Добавить в `nfqws2-mihomo` (`rust/mihomo/src/convert/`) парсеры WG/AWG `.conf` и `wg://`/`wireguard://`/`awg://` URI, дающие mihomo-узел `type: wireguard` с `amnezia-wg-option`; проверка версий AWG 1/2/3/3.1 и ошибки неподдерживаемых полей (без утечки секретов в ошибки).

**Architecture:** Новые модули `wg_conf.rs` (INI-разбор `[Interface]`/`[Peer]` → узел) и `wg_uri.rs` (разбор Shadowrocket-URI). Оба экспортируются из `convert/mod.rs` через уже существующий `ParseError`-стиль. Входы валидируются (ключи base64 32 байта, порт 1..65535, адреса/маски, AWG-поля только при версии 1/2/3/3.1), неизвестные поля — ошибка с именем поля, без значений. Тесты — `#[cfg(test)]` внутри модулей (unit, без внешних бинариков); интеграция `mihomo -t` — через существующий `apply_config`/фейковый `mihomo` в `rust/panel/src/mihomo.rs` (расширение POST /api/mihomo/import не требуется для 1.3.1 — задачи 1.4-1.5).

**Tech Stack:** Rust, `serde_json`, workspace линты (`cargo clippy --locked --all-targets -- -D warnings`), `cargo fmt`.

**Spec:** `openspec/changes/universal-proxy-config/{proposal.md,design.md,tasks.md}` — раздел 1.3.1, строка 10-11 tasks.md.

## Global Constraints

- allowed_paths: `rust/, frontend/src/, openspec/changes/universal-proxy-config/, packaging/, scripts/, .github/workflows/, docs/, CHANGELOG.md`.
- Запрещено: `cmd/`, `internal/`, `*.go`, `dist/`, `target/`, `*.ipk`, данные роутера.
- Контракты: C1 (секреты не в логах/ошибках), C2 (legacy-Go не трогать), C3 (не коммитить generated), C8 (clippy -D warnings), C9 (compact-бинарь собирается), C12 (CHANGELOG.md при поведении, виденном пользователем), C14 (нет AI-атрибуции в коммитах).
- Не менять `awg.json` / `awg-profile`; не писать свой proxy-движок.
- У каждой версии AWG (1, 2, 3, 3.1) свой набор разрешённых полей; неизвестное поле — ошибка с именем поля.

## Review Focus

(вводные классы / режимы отказа, которые специфика подразумевает, но ни один тест задачи не затрагивает — и тест, который их прикует):

1. `.conf` с `[Peer]` без `Endpoint` → ошибка `MissingField` (порт обязателен для mihomo wireguard).
2. AWG-поле (например `ObfsParam`) без `AWGVer` → ошибка `BadAWGVersion`.
3. AWG-версия 4 или `3.1.0` → ошибка `BadAWGVersion`.
4. Ключ не base64 или не 32 байта → `BadKey`, ключ не в тексте ошибки.
5. Неизвестное поле в `[Interface]`/`[Peer]` → `UnknownField`, только имя поля, без значения.
6. Шаблон `${...}` или комментарий в значении → парсер не ломается (комментарий обрезается).
7. `wg://` с невалидным `obfsParam` JSON → ошибка, секреты не в ошибке.
8. awg URI с `obfs=amneziawg` но без `obfsParam` для AWG → ошибка (обязательно).

---

### Task 1: wg_conf.rs — парсер WG/AWG `.conf`

**Files:**
- Create: `rust/mihomo/src/convert/wg_conf.rs`
- Modify: `rust/mihomo/src/convert/mod.rs` — `pub mod wg_conf;`, экспорт `parse_wg_conf` + `WgConfError` из `lib.rs` (если нужно publicly).
- Test: `#[cfg(test)]` внутри `wg_conf.rs`.

**Interfaces:**
- Consumes: `&str` — текст `.conf`.
- Produces: `Result<Value, WgConfError>` — `Value::Object` mihomo proxy: `name`, `type: wireguard`, `server`, `port`, `private-key`, `public-key`, `reserved`, опционально `address`, `mtu`, `allowed-ips`, `amnezia-wg-option {awg-ver, jnc, obfs, obfs-param, i1..i5, header-protection-key}`.

- [ ] **Step 1: Write the failing test** —unit-тесты: plain WG, AWG 3 с `Obfs=amneziawg`+`ObfsParam`, AWG 3.1 с `I1..I5`, `HeaderProtectionKey`, mauvais AWG-версия, неизвестное поле, отсутствующий `PrivateKey`, ключ не в ошибке.
- [ ] **Step 2: Run `cargo test -p nfqws2-mihomo wg_conf`** — ожидается компиляция не проходит / тесты красные (модуля нет).
- [ ] **Step 3: Implement `parse_wg_conf`** в `wg_conf.rs` (минимально, только поля задачи: Interface PrivateKey/Address/MTU/AWG-поля, Peer PublicKey/Endpoint/AllowedIPs/PersistentKeepalive/AWG-поля).
- [ ] **Step 4: Run `cargo test -p nfqws2-mihomo wg_conf`** — все зелёные.
- [ ] **Step 5: `cargo clippy -p nfqws2-mihomo --all-targets -- -D warnings`** — зелёный.
- [ ] **Step 6: Commit.**

### Task 2: wg_uri.rs — парсер `wg://`/`wireguard://`/`awg://`

**Files:**
- Create: `rust/mihomo/src/convert/wg_uri.rs`
- Modify: `rust/mihomo/src/convert/mod.rs` — `pub mod wg_uri;`, экспорт.
- Test: `#[cfg(test)]` внутри `wg_uri.rs`.

**Interfaces:**
- Consumes: `&str` — полный URI `wg://...` / `wireguard://...` / `awg://...`.
- Produces: `Result<Value, WgUriError>` — тот же shape `Value::Object` что и `wg_conf` (тип wireguard).

- [ ] **Step 1: Write the failing test** — `wg://` с `privateKey`/`publicKey`/`endpoint`/`allowedIPs`, `awg://` с `obfs=amneziawg`+`obfsParam`, невалидный `obfsParam`, без `obfs` на awg → ошибка.
- [ ] **Step 2: Run `cargo test -p nfqws2-mihomo wg_uri`** — красный.
- [ ] **Step 3: Implement `parse_wg_uri`** в `wg_uri.rs`.
- [ ] **Step 4: Run `cargo test -p nfqws2-mihomo wg_uri`** — зелёный.
- [ ] **Step 5: clippy — зелёный.**
- [ ] **Step 6: Commit.**

### Task 3: Экспорт и фикстуры в convert/mod.rs

**Files:**
- Modify: `rust/mihomo/src/convert/mod.rs` — `pub use wg_conf::{...}; pub use wg_uri::{...};` (или留ть pub mod).
- Modify: `CHANGELOG.md` — раздел `## [Unreleased]`, запись об импорте WG/AWG.

- [ ] **Step 1: Добавить `pub mod` / `pub use` в `mod.rs`; проверить `cargo build -p nfqws2-mihomo`.**
- [ ] **Step 2: `CHANGELOG.md` — запись в `[Unreleased]`.**
- [ ] **Step 3: `cargo test -p nfqws2-mihomo --lib` — все тесты зелёные.**
- [ ] **Step 4: `scripts/agent/check.sh --fast` — зелёный.**
- [ ] **Step 5: Отметить `[x]` в `openspec/changes/universal-proxy-config/tasks.md` для 1.3.1.**
- [ ] **Step 6: Урок в `agents/memory/lessons.md` (если новое).**
- [ ] **Step 7: Commit.**
