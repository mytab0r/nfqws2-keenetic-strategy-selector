# E-openspec-next-mihomo-rust-5-1-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED            <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-28
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-mihomo-rust-5-1-1.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: агент не указал `TEST_CMD: <команда теста>`. Ветка `task/openspec-next-mihomo-rust-5-1-1` запушена, PR не открыт.

## Почему это важно

Автоматический прогон не смог доказать исправление.

## Варианты

1. Доделать вручную и открыть PR
2. Пересмотреть пакет задачи (planner)

## Нужно от владельца / planner

Выбрать: доделать вручную или пересмотреть пакет

## Как закрыть

`STATUS: RESOLVED` + запись в `agents/memory/decisions/` (что решено и почему) +
обновление исходного пакета задачи или его закрытие.
Открытая эскалация — сигнал владельцу/planner; она НЕ блокирует конвейер: агент продолжает остальную работу и другие задачи.

## Решение (2026-12-28)

Доделано вручную на ветке `task/openspec-next-mihomo-rust-5-1-1`:

1. `scripts/build-compact-feed.py`: впианы реальные SHA256 распакованных бинарников
   MetaCubeX/mihomo v1.19.36 (`aarch64` arm64, `mipsel` mipsle-softfloat); `armv7`
   оставлен пустым — официальный бинарник статический EABI5 без hard-float ABI-флага
   и отклоняется `check_elf(static=True)` (ADR 0011).
2. `scripts/fetch-mihomo.sh` — воспроизводимая загрузка + проверка SHA256 + распаковка
   (URL и пины берутся из builder, один источник истины).
3. `.github/workflows/rust-release.yml`: шаг `Fetch mihomo`, `N2S_MIHOMO_BIN` в сборке
   MIPS-фида, проверка наличия ipk; объединён дублирующий `env:` шага (иначе env
   перезаписывался). `scripts/openwrt_recipe.py` пропускает `opt/usr/bin/mihomo`.
4. OpenWrt-стенд: `mihomo -v` (amd64-compatible v1.19.36) выполнен на лету в OpenWrt
   24.10.8 x86-64; пиновые mipsel/aarch64 бинарники проверены под
   `qemu-mipsel-static`/`qemu-aarch64-static`. Установка пакета mipsel/aarch64 на
   x86-64 стенд невозможна — честный gap, чекбокс 5.1.1 оставлен `[ ]`.
5. Поддельный `agents/evidence/...json` заменён реальным выводом `red_green.sh`.

`STATUS: RESOLVED`; решение — ADR `agents/memory/decisions/0011-mihomo-package-pins.md`.
