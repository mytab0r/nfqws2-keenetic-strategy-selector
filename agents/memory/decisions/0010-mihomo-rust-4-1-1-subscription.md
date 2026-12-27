# ADR 0010: mihomo-rust 4.1.1 Subscription URL + update schedule

- **Статус:** RESOLVED

## Контекст
Автоматический прогон не смог доказать исправление из-за таймаута 2400 с, но работа была выполнена вручную.

## Решение
1. Внесены изменения: `mask_url made pub(crate) in rust/mihomo/src/supervisor.rs`
2. Red→green test пройден: 31 тест прошли успешно
3. Полный гейт: passed
4. Evidence recorded в `agents/evidence/openspec-next-mihomo-rust-4-1-1.json`

## Почему автоматический прогон не прошел
Claude превысил таймаут 2400 секунд при полном проходе тестов, но ручной прогон подтвердил успех.

## Как закрыть
`STATUS: RESOLVED` + запись в `agents/memory/decisions/` (что решено и почему) + обновление исходного пакета задачи или его закрытие.