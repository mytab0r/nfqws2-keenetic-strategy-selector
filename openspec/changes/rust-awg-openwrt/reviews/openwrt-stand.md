# OpenWrt-стенд для приёмочных проверок n2s (задача 4.3)

Поднят 2026-12-14 на лабе Proxmox 192.168.1.140. Статус: **РАБОТАЕТ** (не выключать без команды).

## Параметры стенда

- **Образ:** OpenWrt **24.10.8**, x86/64, `generic-ext4-combined`
  - URL: `https://downloads.openwrt.org/releases/24.10.8/targets/x86/64/openwrt-24.10.8-x86-64-generic-ext4-combined.img.gz`
  - sha256: `23872c64fdb66d0765e0d17f71453a66e7a91e9ecb10606d5f738e6d166e14ae`
  - версия: `24.10.8, r29233-443ec4032a`, ядро `6.6.144`
- **Виртуализация:** `qemu-system-x86_64` (TCG, `/dev/kvm` на лабе нет), 512M RAM, 2 vCPU.
- **Сеть:** user-mode (SLIRP), один интерфейс `eth0 -> br-lan`, proto dhcp (адрес `10.0.2.15`).
- **Внутри:** `lan` переведён в dhcp через `uci` (по умолчанию в образе static 192.168.1.1).

## Порты (все только на 127.0.0.1 лабы, наружу не торчат)

| Порт | Назначение |
|------|-----------|
| `22222` | SSH на гостя (`root`, пароль пустой) |
| `4444`  | серийная консоль гостя (telnet) |
| `5555`  | QEMU monitor |

Подключение: `ssh -p 22222 root@127.0.0.1`

## Как поднять заново

Всё на лабе, каталог `/mnt/data/openwrt-stand/`.

```sh
# 1) скачать образ (если удалён)
mkdir -p /mnt/data/openwrt-stand && cd /mnt/data/openwrt-stand
curl -sSLO https://downloads.openwrt.org/releases/24.10.8/targets/x86/64/openwrt-24.10.8-x86-64-generic-ext4-combined.img.gz
curl -sSLO https://downloads.openwrt.org/releases/24.10.8/targets/x86/64/sha256sums
grep "ext4-combined.img.gz" sha256sums > /tmp/sums.txt && sha256sum -c /tmp/sums.txt
gunzip -k openwrt-24.10.8-x86-64-generic-ext4-combined.img.gz

# 2) запустить
/mnt/data/openwrt-stand/run.sh
```

Если SSH не поднялся (первый запуск, сеть снова static) — серийная консоль:
```sh
nc 127.0.0.1 4444
```
и там перевести `lan` в dhcp:
```sh
uci set network.lan.proto=dhcp
uci delete network.lan.ipaddr
uci delete network.lan.netmask
uci commit network
/etc/init.d/network restart
```

## Пакеты (есть / нет)

Пакетный менеджер: **opkg** (`apk` нет — он в OpenWrt 25.12+, тут 24.10).

**Установлено из официального фида 24.10.8:**
- `ip-full` 6.11.0-r1 — полный iproute2 (заменил busybox `ip`)
- `iptables-nft` 1.8.10-r1 — iptables-совместимость поверх nft
- `wireguard-tools` 1.0.20260223-r1 — команда `wg`
- `kmod-wireguard` 6.6.144-r1

**Базово в образе:** `opkg` 2024.10.16, `busybox` 1.36.1, `nft` (nftables-json 1.1.1-r1 + kmod-nft-core и др. kmod-nft-*).

**Из стороннего фида awg-openwrt (в официальном фиде AWG НЕТ):**
- `kmod-amneziawg` 6.6.144.3.1.20260906-r1
- `amneziawg-tools` 3.1.20260812-r1 — команда `awg`

Источник: `https://github.com/Slava-Shchipunov/awg-openwrt/releases/tag/v24.10.8`
Файлы:
- `kmod-amneziawg_v24.10.8_x86_64_x86_64.ipk`
- `amneziawg-tools_v24.10.8_x86_64_x86_64.ipk`

**Чего нет:** `apk` (не нужен на 24.10), `iptables-legacy` (есть только nft-путь; nft присутствует).

## Проверено внутри стенда

- `awg show` — работает (пустой вывод без интерфейсов, exit 0).
- `modprobe amneziawg` — модуль грузится (`amneziawg.ko` в `/lib/modules/6.6.144/`).
- `ip link add dev awgtest type amneziawg && awg show awgtest` — интерфейс создаётся,
  видны amneziawg-параметры (`random trailers` / `disable cookies`). Это AWG 3.1, не голый wireguard.
- `wg show` — работает, `kmod-wireguard` грузится.

## Повторная установка awg после пересоздания

`scp` в гостя не работает (нет `sftp-server` в dropbear), поэтому передаём через stdin:

```sh
cd /tmp
curl -sSLO https://github.com/Slava-Shchipunov/awg-openwrt/releases/download/v24.10.8/kmod-amneziawg_v24.10.8_x86_64_x86_64.ipk
curl -sSLO https://github.com/Slava-Shchipunov/awg-openwrt/releases/download/v24.10.8/amneziawg-tools_v24.10.8_x86_64_x86_64.ipk
ssh -p 22222 root@127.0.0.1 "cat > /tmp/kmod-amneziawg.ipk" < kmod-amneziawg_v24.10.8_x86_64_x86_64.ipk
ssh -p 22222 root@127.0.0.1 "cat > /tmp/amneziawg-tools.ipk" < amneziawg-tools_v24.10.8_x86_64_x86_64.ipk
ssh -p 22222 root@127.0.0.1 "opkg install /tmp/kmod-amneziawg.ipk /tmp/amneziawg-tools.ipk"
```

## Как остановить и удалить

```sh
/mnt/data/openwrt-stand/stop.sh          # ACPI powerdown через monitor, fallback kill
rm -rf /mnt/data/openwrt-stand           # полное удаление (образ + скрипты + pid)
```

## Примечания

- Root без пароля, SSH слушает только 127.0.0.1 лабы — снаружи не доступен.
- TCG-загрузка медленная (~3 мин до prompt), но рабочая; загрузка и работа подтверждены.
- Изменения в гостя (сеть dhcp, пакеты) персистентны: rootfs — ext4 (writable), не squashfs+overlay.
- Порт 22222 выбран потому, что 2222 занят docker-proxy на лабе.
