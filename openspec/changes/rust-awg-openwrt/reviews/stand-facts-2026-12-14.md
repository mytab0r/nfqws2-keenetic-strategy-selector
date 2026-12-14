# Факты живого стенда OpenWrt для задач 2.2 / 2.3

Дата: 2026-12-14. Стенд: qemu на лабе Proxmox, OpenWrt 24.10.8, ядро 6.6.144,
`kmod-amneziawg` 3.1.20260906, `amneziawg-tools` awg v3.1.20260812.
Доступ: `ssh -J root@192.168.1.140 -p 22222 root@127.0.0.1 '<cmd>'` — работает.
На стенде нет python; все команды — shell/OpenWrt-утилиты. Код репозитория не
менялся. Приватные ключи сгенерированы на стенде, в отчёт не попали (в выводах
заменены на `<private-key redacted>`); после проверки удалены. Тестовые
интерфейсы удалены.

## 0. Доступ и версии (пункт 6)

Команда:
```sh
ssh -J root@192.168.1.140 -p 22222 root@127.0.0.1 '
cat /sys/module/amneziawg/version
modinfo -F version amneziawg; echo "modinfo -F rc=$?"
modinfo amneziawg
opkg status kmod-amneziawg | grep -i version
awg --version
uname -r'
```

Дословный вывод:
```
cat: can't open '/sys/module/amneziawg/version': No such file or directory
rc=1
=== modinfo -F version amneziawg ===
rc=255
=== modinfo amneziawg (no -F) ===
filename:	/lib/modules/6.6.144/amneziawg.ko
intree:		Y
alias:		net-pf-16-proto-16-family-amneziawg
alias:		rtnl-link-amneziawg
license:	GPL v2
depends:	libcurve25519-generic,udp_tunnel,ip6_udp_tunnel,libchacha20poly1305,chacha-x86_64,curve25519-x86_64
retpoline:	Y
name:		amneziawg
vermagic:	6.6.144 SMP mod_unload
parm:		bogus_endpoints (int)
parm:		bogus_endpoints_prefix (charp)
parm:		bogus_endpoints_prefix6 (charp)
rc=0
=== opkg status kmod-amneziawg ===
Version: 6.6.144.3.1.20260906-r1
=== awg --version ===
amneziawg-tools v3.1.20260812 - https://amnezia.org
=== uname -r ===
6.6.144
```

Следствие для кода (2.3):
- Шаг 1 цепочки диагностики (`/sys/module/amneziawg/version`) на этом ядре
  **отсутствует** → нужен fallback.
- Шаг 2 (`modinfo -F version amneziawg`) возвращает **пусто и rc=255** (у модуля
  нет поля `version`). Это не «ошибка modinfo», а штатный «версии нет» —
  отличать rc≠0 + пустой вывод от «команды нет».
- Шаг 3 (версия пакета) работает: `Version: 6.6.144.3.1.20260906-r1`.
- `modinfo` присутствует (`/sbin/modinfo`), поэтому fallback на пакет
  достигается только если явно трактовать пустой `-F version` как «unknown».
- `alias: rtnl-link-amneziawg` объясняет, почему тип интерфейса называется
  `amneziawg` (см. п.1).

## 1. Создание интерфейса (пункт 1)

Команда и дословный вывод:
```sh
ip link add dev awg99 type amneziawg ; echo rc=$?
ip link add dev awg98 type awg ; echo rc=$?      # отдельное имя, чтобы не поймать "File exists"
ip link add dev tun99 type amneziawg ; echo rc=$?
ip link show awg99
ip link show tun99
```
```
=== 1a: ip link add awg99 type amneziawg ===
rc=0
=== 1b: ip link add awg98 type awg (fresh name) ===
Error: Unknown device type.
rc=2
=== 1c: ip link add tun99 type amneziawg ===
rc=0
=== awg99 ===
6: awg99: <POINTOPOINT,NOARP> mtu 1420 qdisc noop state DOWN mode DEFAULT group default qlen 1000
    link/none
=== tun99 ===
7: tun99: <POINTOPOINT,NOARP> mtu 1420 qdisc noop state DOWN mode DEFAULT group default qlen 1000
    link/none
```
(Первый прогон `type awg` на уже занятом имени дал `RTNETLINK answers: File
exists` — это не про тип; на свежем имени тип `awg` = `Error: Unknown device
type.`.)

Следствие для кода:
- Тип ровно **`amneziawg`**; `type awg` не существует. (`ip link add ... type
  amneziawg` — единственная корректная форма.)
- **Префикс `awg` у имени не обязателен**: `tun99` создан типом `amneziawg`
  успешно. Ограничение «только awgN» — соглашение панели, не ядра.

## 2. Конфиг: `awg set` и `awg setconf` (пункт 2)

```sh
awg genkey > /tmp/k                     # приватный ключ только на стенде
awg pubkey < /tmp/k
awg set awg99 private-key /tmp/k listen-port 51999 fwmark 0x1 ; echo rc=$?
awg set awg99 fwmark 0x1 ; echo rc=$?   # отдельно
{ echo "[Interface]"; echo "PrivateKey = $(cat /tmp/k)";
  echo "ListenPort = 51998"; echo "FwMark = 0x1"; } > /tmp/awg99.conf
awg setconf awg99 /tmp/awg99.conf ; echo rc=$?
```
```
genkey rc=0
Warning: writing to world accessible file.
Consider setting the umask to 077 and trying again.
pubkey: k5WfcBFfvQ2QKCFCQextWvOuMw2ZdzyflyFcQF+NWkQ=
=== awg set ... private-key /tmp/k listen-port 51999 fwmark 0x1 ===
rc=0
=== awg set awg99 fwmark 0x1 (alone) ===
rc=0
=== awg setconf awg99 /tmp/awg99.conf ===
rc=0
```

Следствие для кода (2.3):
- Оба способа применения конфига работают при root и в kernel-режиме:
  `awg set <iface> private-key FILE listen-port N fwmark 0x1` и
  `awg setconf <iface> <conf>`.
- `fwmark` задаётся и отдельной командой (`awg set awg99 fwmark 0x1` → rc=0),
  т.е. пробой `awg set` можно проверять совместимость без полного конфига.
- Предупреждение genkey про world-accessible файл — ожидаемое (umask), не ошибка.

## 3. `awg show` / `awg show dump` (пункт 3)

### 3a. dump интерфейса `awg99` (после setconf, без пира)
Команда: `awg show awg99 dump` → rc=0. Первое поле (private-key) скрыто:
```
<private-key redacted>	k5WfcBFfvQ2QKCFCQextWvOuMw2ZdzyflyFcQF+NWkQ=	51998	0	0	0	0	0	0	0	1	2	3	4	(null)	(null)	(null)	(null)	(null)	(none)	0	0	0	0	0	0	off	off	0x1
```

Разбор: **29 полей через TAB** у строки интерфейса:
- 1 `private-key` (в открытом виде!), 2 `public-key`, 3 `listen-port`;
- 4–14 — параметры AmneziaWG (наблюдаемые значения `0 0 0 0 0 0 0 1 2 3 4`);
- 15–19 — `(null)` ×5; 20 — `(none)`;
- 21–26 — `0` ×6 (счётчики);
- 27–28 — `off off` (`random trailers`, `disable cookies`);
- **29 — `fwmark` (`0x1`)**.

Дословная форма (как в ответе стенда, ключ скрыт):
```
<private-key redacted>	k5WfcBFfvQ2QKCFCQextWvOuMw2ZdzyflyFcQF+NWkQ=	51998	0	0	0	0	0	0	0	1	2	3	4	(null)	(null)	(null)	(null)	(null)	(none)	0	0	0	0	0	0	off	off	0x1
```

### 3b. dump с пиром
Команда: `awg show awg99 dump` (после `awg set peer <PUB> endpoint 192.0.2.10:51820 allowed-ips 10.9.0.0/24 persistent-keepalive 25`) → rc=0:
```
<private-key redacted>	C5wif9rkj1zCF0YdPxuefSFyAIC/+IuZUGg1i3A56EU=	51999	0	0	0	0	0	0	0	1	2	3	4	(null)	(null)	(null)	(null)	(null)	(none)	0	0	0	0	0	0	off	off	0x1
piYw/AWyg0Tw1OXgNfeN8kes4kf4E6d1NKU2CwXNEFA=	(none)	192.0.2.10:51820	10.9.0.0/24	0	0	0	25
```
Строка пира — **8 полей, стандартный WG-порядок**:
`public-key  preshared-key  endpoint  allowed-ips  latest-handshake  rx  tx  persistent-keepalive`.

### 3c. dump для `tun99` (имя без префикса awg)
Команда: `awg show tun99 dump` → rc=0:
```
(none)	(none)	0	0	0	0	0	0	0	0	1	2	3	4	(null)	(null)	(null)	(null)	(null)	(none)	0	0	0	0	0	0	off	off	off
```
Тоже **29 полей**; private/public = `(none)`, listen-port `0`, последнее поле
(fwmark) = `off` (не задан).

### 3d. human-формат (`awg show awg99`), для сравнения
```
interface: awg99
  public key: C5wif9rkj1zCF0YdPxuefSFyAIC/+IuZUGg1i3A56EU=
  private key: (hidden)
  listening port: 51999
  fwmark: 0x1
  random trailers: off
  disable cookies: off

peer: piYw/AWyg0Tw1OXgNfeN8kes4kf4E6d1NKU2CwXNEFA=
  endpoint: 192.0.2.10:51820
  allowed ips: 10.9.0.0/24
  persistent keepalive: 25
```

Следствие для кода (2.2/2.3):
- `awg show <iface> dump` работает в kernel-режиме **без UAPI-сокета** и **не
  требует префикса `awg`** — dump читается и для `tun99`. Значит префикс для
  чтения не обязателен; панель ограничивает выбор имени сама (2.1).
- Строка пира — ровно 8 полей WG-формата. Существующий `parse_dump`
  (`rust/awg-profile/src/firmware.rs:45`) читает первое поле интерфейса как
  private (отбрасывает), второе как device public, затем peer-строки по 8
  полям — **совместим с реальным выводом `awg ... dump` без изменений**.
- **Важно для тех, кто читает fwmark из dump:** в заголовке интерфейса dump НЕ
  4 поля `private public port fwmark`, а 29, и `fwmark` — **последнее (29-е)**,
  а не 4-е. 4-е поле = `0` (AWG-параметр). `parse_dump` fwmark не парсит, так
  что для 2.2 это не блокер, но любую реализацию «fwmark из dump» писать по
  последнему полю.
- **Безопасность:** dump отдаёт private-key в открытом виде (поле 1), в отличие
  от human-формы (`private key: (hidden)`). Код не должен логировать/сериализовать
  строку dump целиком; `parse_dump` уже отбрасывает поле 1.

## 4. Кросс-инструмент `wg` ↔ `awg` (пункт 4)

```sh
wg show awg99 ; echo rc=$?
wg show awg99 dump ; echo rc=$?
ip link add dev wg98 type wireguard ; echo rc=$?
awg show wg98 dump ; echo rc=$?
awg show wg98 ; echo rc=$?
```
```
=== wg show awg99 ===
Unable to access interface: Not supported
rc=1
=== wg show awg99 dump ===
Unable to access interface: Not supported
rc=1
=== create wg98 type wireguard ===
rc=0
=== awg show wg98 dump ===
Unable to access interface: Not supported
rc=1
=== awg show wg98 (human) ===
Unable to access interface: Not supported
rc=1
```

Следствие для кода (1.3/2.2):
- Семьи несовместимы в обе стороны: `wg` не видит `awg*`, `awg` не видит
  wireguard-интерфейс. Ошибка единая: `Unable to access interface: Not supported`
  (rc=1, в stderr), НЕ «No such device».
- Это подтверждает правило «выбор инструмента по семейству, без fallback»:
  fallback `awg*`→`wg` вернёт эту ошибку, а не пустой/ложный dump.

## 5. UAPI-сокет (пункт 5)

```sh
ls -la /var/run/wireguard/ ; echo rc=$?
test -e /var/run/wireguard/awg99.sock && echo EXISTS || echo ABSENT
ls /var/run/ | grep -i wire ; echo grep_rc=$?
# повтор после awg setconf/set:
ls -la /var/run/wireguard/ ; echo rc=$?
```
```
ls: /var/run/wireguard/: No such file or directory
rc=1
ABSENT
grep_rc=1
ls: /var/run/wireguard/: No such file or directory
rc=1
```

Следствие для кода (2.2):
- Каталога `/var/run/wireguard/` нет вовсе, сокета `awg99.sock` нет ни после
  `awg set`, ни после `awg setconf`. В kernel-режиме UAPI-сокета нет —
  чтение ядерного `awg*` обязано идти через `awg show dump`, сокет-ветка
  неприменима.

## 6. Уборка (пункт 7)

```sh
ip link del awg99 ; echo rc=$?
ip link del tun99 ; echo rc=$?
ip link del wg98 ; echo rc=$?
rm -f /tmp/k /tmp/pk /tmp/awg99.conf ; echo rc=$?
ip link show | grep -E "awg99|tun99|wg98" ; echo grep_rc=$?
ls -la /tmp/k /tmp/awg99.conf
```
```
del awg99 rc=0
del tun99 rc=0
del wg98 rc=0
rm rc=0
grep_rc=1          # тестовых интерфейсов нет
ls: /tmp/k: No such file or directory
ls: /tmp/awg99.conf: No such file or directory
```
Пользовательские настройки/маршруты не трогались; тестовые интерфейсы и
временные файлы удалены.

## Итог для 2.2 / 2.3

2.2 (чтение ядерного `awg*` из dump без сокета):
- dump доступен без UAPI; инструмент `awg`, peer-строки 8 полей — текущий
  `parse_dump` совместим.
- dump работает и без префикса `awg`; ограничение имени — на стороне панели.
- dump содержит private-key в открытом виде → не логировать.

2.3 (kernel-режим, пробой `awg set`, диагностика версии):
- тип интерфейса — `amneziawg` (не `awg`); имя без префикса допустимо.
- `awg set ... fwmark 0x1` и `awg setconf` работают → пробой совместимости
  через `awg set` реализуем.
- цепочка версии на стенде: sysfs `version` НЕТ → `modinfo -F version`
  пусто/rc=255 → версия пакета `6.6.144.3.1.20260906-r1`. Пустой `modinfo -F`
  (rc=255) надо трактовать как «unknown» и переходить к пакету.
