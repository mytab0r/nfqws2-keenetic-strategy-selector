# Doctor baseline — живой KN-1010 (пункт 0.5)

Дата: 2027-01-02. Роутер: Keenetic KN-1010 (192.168.1.1), ядро `4.9-ndm-6`,
панель `/opt/lib/nfqws2-strategy/n2s-compact 2.1.64+awgfix6`.
Только чтение: `POST /api/auth/login` → `GET /api/system/doctor`,
`GET /api/system/doctor/{id}`, `GET /api/diagnostics/report`. На диск роутера
ничего не писалось.

## Сводка `GET /api/system/doctor` (16 проверок)

| id | severity | auto | found | summary |
|---|---|---|---|---|
| `awg.receipt.stray_active` | blocking | да | нет | |
| `awg.receipt.dangling_target` | warn | нет | нет | |
| `awg.engine.orphan_socket` | warn | да | нет | |
| `awg.engine.native_available` | warn | нет | да | нативный AmneziaWG доступен, но модуль собран под другое ядро: `vermagic=4.9-ndm-5 != kernel 4.9-ndm-6` |
| `awg.engine.module_outdated` | warn | нет | да | `amneziawg.ko vermagic 4.9-ndm-5 != kernel 4.9-ndm-6`; пересборка: `packaging/build-amneziawg-module.sh` |
| `awg.address.panel_collision` | warn | нет | да | дубликаты адресов: 1 (`172.16.0.2`: `awg-5b0d3aedb6e4`, `awg-383d67023555`, `awg-10ea4ad60a64`) |
| `awg.address.foreign_owner` | warn | нет | нет | |
| `awg.engine.foreign_go` | warn | нет | нет | |
| `awg.rules.orphan_route` | warn | нет | нет | |
| `rules.helper.stale` | warn | да | нет | |
| `accel.landmark.foreign_boot` | warn | да | нет | |
| `nfqws.go_hooks` | warn | нет | нет | |
| `fs.temp_residue` | info | да | нет | |
| `panel.duplicate` | warn | нет | нет | |
| `awg.active_id.dangling` | warn | нет | нет | |
| `data.json.valid` | blocking | нет | нет | |

## Находки

1. `awg.engine.native_available` / `awg.engine.module_outdated` — известная
   находка: `amneziawg.ko` в `/opt/etc/awg-manager/modules/` собран под
   `4.9-ndm-5` (версия файла 1.0.3), ядро `4.9-ndm-6`. Лечение — пересборка
   скриптом `packaging/build-amneziawg-module.sh` (ADR `adr-native-awg.md`);
   в рамках read-only прогона не применялось.
2. `awg.address.panel_collision` — три профиля панели делят адрес `172.16.0.2`:
   `awg-5b0d3aedb6e4`, `awg-383d67023555`, `awg-10ea4ad60a64`. Новый факт
   для `doctor-baseline`; переаллокация — пункт 3.3.2 (уже реализован),
   на живом роутере не применялась.

## Проверка роутеров

- `GET /api/system/doctor/{id}` — HTTP 200 для всех 16 id отчёта.
- `GET /api/diagnostics/report` (30 192 байта) — 0 вхождений `private_key`,
  `preshared`, `password`, `endpoint`.

## Примечание

На роутере установлена сборка `2.1.64+awgfix6`; набор проверок совпадает с
`GET /api/system/doctor` из текущего `n2s` (16 id).
