# ADR 0011: Пакет `nfqws2-strategy-mihomo` (change mihomo-rust, 5.1.1)

- **Статус:** принято (2026-12-28)
- **Контекст:** пункт 5.1.1 требует пакет mihomo для mipsel/arm64 и установку на
  OpenWrt-стенд. mihomo — внешний Go-бинарник, не собирается cargo, поэтому
  нужен SHA256-пин и проверка ELF, как у `awgtun-cli`.
- **Связанная эскалация:** `agents/escalations/E-openspec-next-mihomo-rust-5-1-1.md` (RESOLVED).

## Решение

1. Источник — официальный релиз MetaCubeX/mihomo `v1.19.36`; пины в
   `scripts/build-compact-feed.py`:
   - `aarch64` ← `mihomo-linux-arm64-v1.19.36.gz`;
   - `mipsel` ← `mihomo-linux-mipsle-softfloat-v1.19.36.gz`;
   - `armv7` не пинуется: официальный `mihomo-linux-armv7-v1.19.36.gz` —
     статический Go EABI5 без `EF_ARM_ABI_FLOAT_HARD`, `check_elf(static=True)`
     его отклоняет. Ослаблять проверку без отдельного решения не стали;
     сборка для armv7 падает явно («not pinned for arch»).
2. Доставка — `scripts/fetch-mihomo.sh <arch> <out-dir>`: берёт версию, ассет и
   пин из builder, скачивает, сверяет SHA256 распакованного бинарника, кладёт
   `<out-dir>/mihomo`. В `rust-release.yml` шаг `Fetch mihomo` + `N2S_MIHOMO_BIN`.
3. `scripts/openwrt_recipe.py` разрешает путь `opt/usr/bin/mihomo` → `usr/bin/mihomo`.

## Проверка

- `python3 scripts/test-compact-feed.py` (26 тестов, включая пины, SHA256/ELF/
  unpinned/OpenWrt-путь).
- `scripts/fetch-mihomo.sh` для mipsel и aarch64 — `OK`; armv7 — rc=2 fail-loud.
- `mihomo -v` для пиновых mipsel/aarch64 под `qemu-mipsel-static`/`qemu-aarch64-static`
  и amd64-compatible на OpenWrt-стенде 24.10.8 x86-64: `v1.19.36`, rc=0.
- Gap: установка самого пакета mipsel/aarch64 на x86-64 стенде невозможна;
  нужна сборка OpenWrt-фида в CI (`compact.yml`) на aarch64.
