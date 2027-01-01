# E-vps-awgtun-bootstrap

STATUS: OPEN

Вопрос владельцу: разрешить замену VPS-bootstrap AWG 3.1
(`rust/awg-profile/src/deploy/bootstrap.rs`, legacy-скрипты
`internal/services/awg/*`) на серверный запуск Rust-движка `awgtun-cli` и
указать, откуда VPS получает бинарь (пакет фида / отдельный релиз под
x86_64/arm сервера).

Контекст: текущий bootstrap проверяет/ставит `amneziawg-go` и `awg-quick`
(Go-хвост). Legacy `internal/**` read-only (AGENTS §5), серверная роль
`awgtun-cli` и поставка на VPS в репозитории не доказаны. Change
`rust-multiprotocol` не меняет bootstrap; панель и роутерная поставка
остаются Rust-only. Продолжение — отдельный change после ответа.
