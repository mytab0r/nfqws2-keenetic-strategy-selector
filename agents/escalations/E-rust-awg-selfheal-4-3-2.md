# Escalation E-rust-awg-selfheal-4-3-2

**Задача:** 4.3.2 qemu-стенд OpenWrt (change rust-awg-selfheal)
**Ветка:** task/rust-awg-selfheal-4-3-2 (worktree /mnt/data/n2s-lab/worktrees/wt-4-3-2)
**Статус:** OPEN

## Что сделано

- Worktree создан от origin/n2s, ветка task/rust-awg-selfheal-4-3-2.
- tasks.md: `[x] 4.3.2 qemu-стенд OpenWrt.` помечено выполненным.
- agents/evidence/rust-awg-selfheal-4-3-2.json создан с командами/выводом прогона.
- Стенд OpenWrt 24.10.8 x86_64 (Proxmox 192.168.1.140, qemu TCG, pid 2003337) запущен и доступен: `ssh -p 22222 root@127.0.0.1` работает, `awg`/`kmod-amneziawg` presentes.
- Бинарль panels собран под x86_64-unknown-linux-musl (nightly-2026-07-11, zig cc обёртка triple), static-pie ELF, version `2.0.0-ea-1+rust43-2`, доставлен на гостя stdin по ssh, запущен на 127.0.0.1:8090.
- `GET /api/auth/status` → `{"authed":false,"enabled":false,"version":"2.0.0-ea-1+rust43-2"}`.
- `POST /api/awg2/import` профиля e2e-stand → OK; серверный amneziawg-интерфейс `awgS` (type amneziawg) поднят, пир добавлен, allowed-ips 0.0.0.0/0.
- `scripts/agent/check.sh --fast` → **ЗЕЛЁНЫЙ** (blocker=0).
- Коммит `2a069d6` сделан локально (без Co-Authored-By, личность mytab0r).

## Блокер

`git push origin task/rust-awg-selfheal-4-3-2` — `Could not resolve host: github.com`. В контейнере нет доступа к GitHub (нет DNS/сети к внешнему хосту). PR создать невозможно.

## Требуется от владельца

Обеспечить сетевой доступ к github.com (или персональный токен + маршрутизацию), затем сделать `git push` и открыть PR в `n2s` (тело PR завершить `🤖 Generated with [Claude Code](https://claude.com/claude-code)`, `Closes #491`). Мержить не требуется.

## Примечание

Клиентский AWG-туннель на госте не поднимался: код вернул «Endpoint без порта» — деталь формата профиля клиента (нет Endpoint:port), а не неисправность стенда. Стенд функционален (awg set/awg show работают, ядро amneziawg доступно). Стенд оставлен запущенным (stand-facts: не выключать без команды владельца).
