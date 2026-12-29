# E-openspec-next-rust-awg-selfheal-3-1-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED        <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-29
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-rust-awg-selfheal-3-1-1.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `claude` превысил таймаут 2400 с. Ветка `task/openspec-next-rust-awg-selfheal-3-1-1` запущена, PR не открыт.

## Почему это важно

Автоматический прогон не смог доказать исправление.

## Как решено

Реализовано вручную: аддитивное поле `firmware_link` (`{iface, peer_pubkey, linked_at}`) в модели профиля в `rust/awg-profile/src/firmware.rs` с валидацией `validate_firmware_link`, селектором `firmware_link`, сеттером `set_firmware_link`, очисткой `clear_firmware_link`. Поле опционально — старые документы валидны без него. 4 unit-теста в блоке `firmware_link_tests` в `firmware.rs`: absence is valid, set/clear roundtrip, valid WireGuard iface+key accepted, bad forms rejected. Все 4 теста зелёные (`cargo test -p nfqws2-awg-profile --lib firmware_link_tests`). Пункт 3.1.1 в tasks.md помечен [x]. Эскалация закрывается без изменений публичного контракта API.
