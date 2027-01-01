# Change: свой Rust-движок AmneziaWG вместо `amneziawg-go`

## Зачем

Сейчас userspace-путь панели жёстко завязан на внешний Go-демон
`amneziawg-go`: путь движка задаётся в `rust/panel/src/http.rs:99`,
`rust/panel/src/cli.rs:24`, `rust/panel/src/dnsserver/http.rs:84`, launcher
ищет бинарь в `rust/awg-profile/src/client/linux/launcher.rs:79`, установщик
принимает ровно `amneziawg-go` (`rust/panel/src/awg_profiles/install.rs:43`).
На OpenWrt-роутерах (в том числе mipsel) без нативного kernel-модуля
`kmod-amneziawg` и без `amneziawg-go` туннели не поднимаются: ошибка
«движок недоступен …» (`rust/awg-profile/src/client/linux.rs:1384`). Нужен
собственный Rust-движок AmneziaWG (userspace, UAPI-совместимый с
`amneziawg-go`), чтобы панель везла один бинарник и не тянула Go-рантайм.

## Что меняется

1. **Новый crate `rust/awg-engine`** — userspace-движок AmneziaWG:
   UAPI-сокет, TUN-интерфейс, handshake/транспорт WireGuard, обфускация
   AWG 1.x/2.0/3.x (Jc/Jmin/Jmax/S1/S2/H1–H4), таймеры и receipt. Крипто —
   только проверенные крейты (`x25519-dalek`, `chacha20poly1305`, `blake2`),
   свой криптокод не пишем. Бинарь `n2s-awg-engine` кладётся в сборку
   рядом с панелью (compact-assets), кросс-сборка под те же три триплета,
   что `awgtun-cli` в `openspec/changes/rust-awg-openwrt/tasks.md` (2.4).
2. **Удаление `amneziawg-go` из поставки и выбора.** Приоритет движков:
   нативные интерфейсы Keenetic (`nwg*`, прошивка) → Rust-движок
   `n2s-awg-engine` → (вне этого change) интеграция mihomo из
   `openspec/changes/mihomo-rust/`. Go-демон не выбирается, не скачивается
   и не принимается установщиком; старые сообщения preflight заменяются на
   «нужен kmod-amneziawg или встроенный Rust-движок» (`rust/panel/src/preflight.rs:169`).
3. **Изоляция от нативного пути Keenetic.** Решение о движке принимается
   одной функцией по `detect_native_awg` (`rust/awg-profile/src/runtime.rs:450`):
   если нативный путь определён и пригоден (`detected && obfs_module`, а не
   заглушка `usable=false`) — панель работает через прошивочные `nwg*` и
   НЕ запускает Rust-движок и не создаёт `awg*`. Если нативного пути нет
   (OpenWrt, нет `xt_WGOBFS`) — Rust-движок поднимает только собственные
   интерфейсы, не совпадающие с занятыми в `/sys/class/net` и не имеющие
   чужого receipt/сокета. Гарантия: движок отказывается работать с
   интерфейсом, который он не создавал (проверка владельца сокета/receipt),
   поэтому kernel-интерфейсы прошивки и `kmod` не конфликтуют.
4. **Контракт панели.** `Runtime` получает выбор движка и путь к бинарю
   через один конструктор; `native` в статусе остаётся диагностикой,
   `engine` — фактический выбранный движок (`native-firmware`,
   `rust-userspace`, `kernel`, `none`) с причиной. Существующие поля API
   не удаляются; `detect_native_awg` сохраняется и становится входом выбора.
5. **Порядок работ.** Сначала закрепляется нативный путь Keenetic
   (существующие `nwg*`, без запуска своего демона), затем Rust-движок
   заменяет `amneziawg-go` на OpenWrt/без нативного модуля, затем —
   интеграция mihomo (`openspec/changes/mihomo-rust/`) как отдельный target
   маршрутизации поверх уже стабильного выбора движка.

## Границы

- Никаких правок прошивки KeeneticOS (`ndmc`, `interface WireguardN`) и
  политик маршрутизации прошивки.
- Не пишем альтернативу mihomo: его интеграция остаётся в
  `openspec/changes/mihomo-rust/`; здесь только выбор движка и точка
  стыковки маршрутов.
- Не дублируем план `rust-awg-openwrt`: платформа/`iface_source`,
  kernel-режим и артефакты берутся оттуда как основание.
- Живой Keenetic и живой OpenWrt-стенд — только для проверки по отдельной
  команде владельца; CI-гейт — unit-тесты на подставном `Runner`.

## Рассмотренные варианты

- Оставить `amneziawg-go` — отклонён: Go-рантайм в поставке, высокий расход CPU
  на mipsel, внешняя зависимость для userspace-пути.
- Нативный `kmod-amneziawg` / интерфейсы прошивки `nwg*` — используется, когда
  доступен (приоритет Keenetic), но не закрывает OpenWrt/mipsel без модуля ядра.
- Свой Rust userspace-движок с UAPI `amneziawg-go` — принят на момент change:
  один бинарь на проверенных крипто-крейтах. По ADR 0013 (Rust-only, #588) стаб
  `n2s-awg-engine` выведен из поставки; единственный Rust-движок — `awgtun-cli`.
