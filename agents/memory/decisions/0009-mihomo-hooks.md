# ADR 0009: Hooks mihomo (ip rule/nft) в плане маршрутизации

- **Статус:** принято (2026-12-25)
- **Контекст:** пункт 3.2 change `mihomo-rust` требует hooks mihomo (ip rule/nft)
  рядом с панельными правилами; на Keenetic — отдельная таблица, политики
  прошивки не трогаются. Живой стенд недоступен, проверка — unit-тесты плана.
- **Связанная эскалация:** `agents/escalations/E-openspec-next-mihomo-rust-3-2.md`.

## Решение

1. `Plan::mihomo_hooks()` в `rust/awg-rules/src/kernel/plan.rs` строит
   `ip rule` (`pref 70`, отдельная RPDB-таблица `17841`) для каждой зоны с
   `Target::Mihomo`: `Tun` — только lookup, `Fwmark(mark)` — lookup по метке,
   `Tproxy` — выделенная метка `0x40000000`.
2. nft-правила (mark/tproxy to `:7893`) пишутся в отдельную таблицу
   `inet n2s_mihomo`; `inet fw4`, цепочки и интерфейсы `nwg*` не затрагиваются.
3. Mihomo-зоны исключены из AWG `Object`-набора (`inventory.rs`, `marked.rs`),
   чтобы не попадать в таблицу AWG `17842` / классификатор.
4. Проверка — unit-тесты `mihomo_target_tests` (`cargo test -p nfqws2-awg-rules`).
