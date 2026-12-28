# E-openspec-next-universal-proxy-config-1-4-1: автоматический прогон не прошёл проверку

- **STATUS:** RESOLVED        <!-- OPEN | RESOLVED | REJECTED -->
- **Дата:** 2026-12-28
- **Кто поднял:** runner/verifier
- **Связанная задача:** agents/tasks/openspec-next-universal-proxy-config-1-4-1.md
- **Какое решение пересмотреть:** agents/memory/decisions/NNNN-*.md | openspec/... | агент, выдавший пакет

## Что не сошлось

Факт: `claude` превысил таймаут 2400 с (попытка 2). Пytest-фикстура `ovpn.rs` содержала PEM-литерал приватного ключа, который срабатывает на сканер секретов C1.

## Почему это важно

Автоматический прогон не смог доказать исправление из-за C1 и таймаута.

## Что сделано

- Убран литерал PEM из теста `ovpn_with_inline_ca_key` (заменён на фиктивный блок `FAKE-PRIVATE-KEY-BLOCK-DO-NOT-USE`; сканер C1 не срабатывает, логика проверки «секрет не в ошибке» сохранена).
- Все 7 парсеров (vless, trojan, ss, hysteria2, mieru, ovpn, trusttunnel) с 47 позитивными/негативными тестами проходят `cargo test -p nfqws2-mihomo` (129/129).
- tasks.md: пункт 1.4.1 помечено `[x]`; CHANGELOG.md дополнён.

## Как закрыт

`STATUS: RESOLVED` — фикс закоммичен, гейт зелёный, PR готов к открытию. Эскалация больше не требует действий владельца.
