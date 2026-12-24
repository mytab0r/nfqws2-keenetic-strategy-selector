#!/usr/bin/env bash
# Единый гейт репозитория. Зеркало CI + то, что CI не ловит.
#
#   scripts/agent/check.sh --fast   # ~10 c: гигиена (секреты, запретные пути, синтаксис, контракты)
#   scripts/agent/check.sh          # полный: + cargo fmt/clippy/compact/tests + frontend
#
# Переменные: SKIP_RUST=1, SKIP_FRONTEND=1, BASE=<ref> (по умолчанию origin/n2s).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

MODE="full"
for a in "$@"; do
  case "$a" in
    --fast) MODE="fast" ;;
    -h|--help) sed -n '1,12p' "$0"; exit 0 ;;
    *) echo "неизвестный аргумент: $a" >&2; exit 2 ;;
  esac
done

FAILED=()
run() { # run <название> <команда...>
  local name="$1"; shift
  echo
  echo "== $name"
  if "$@"; then echo "OK: $name"; else echo "ПРОВАЛ: $name"; FAILED+=("$name"); fi
}

PY="python3"
command -v "$PY" >/dev/null || PY="python"
command -v "$PY" >/dev/null || { echo "нужен python3" >&2; exit 2; }

echo "### ГИГИЕНА"
if "$PY" scripts/agent/hygiene.py --base "${BASE:-origin/n2s}"; then
  echo "OK: гигиена"
else
  echo "ПРОВАЛ: гигиена"; FAILED+=("гигиена")
fi

echo
echo "== Тесты скриптов агентов"
selftests() { for f in scripts/agent/test_*.py; do [ -e "$f" ] || continue; echo "-- $f"; "$PY" "$f" || return 1; done; }
run "agent-selftests" selftests

echo
echo "== Аудит репозитория (agents/audit.py)"
if "$PY" scripts/agent/audit.py > /tmp/agent-audit.txt 2>&1; then
  echo "OK: аудит (блокеров нет)"; tail -6 /tmp/agent-audit.txt | sed 's/^/   /'
else
  echo "ПРОВАЛ: аудит нашёл блокеры"; sed 's/^/   /' /tmp/agent-audit.txt
  FAILED+=("аудит")
fi

run "агентские тесты" "$PY" -m unittest discover -s scripts/agent/tests -p 'test_*.py'

if [ "$MODE" = "fast" ]; then
  echo
  [ ${#FAILED[@]} -eq 0 ] && { echo "FAST-ГЕЙТ ЗЕЛЁНЫЙ"; exit 0; }
  printf 'FAST-ГЕЙТ КРАСНЫЙ: %s\n' "${FAILED[*]}"; exit 1
fi

if [ "${SKIP_RUST:-0}" != "1" ]; then
  if ! command -v cargo >/dev/null; then
    echo "ПРОВАЛ: cargo не найден (нужен для полного гейта)"; FAILED+=("cargo")
  else
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/mnt/data/caches/n2s-target}"
    export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
    # guard: сборка на /mnt/data не должна забивать диск (docs/storage-hygiene.md)
    target_parent="$(dirname "$CARGO_TARGET_DIR")"  # machine-scan: allow
    mkdir -p "$target_parent" /mnt/data/caches/tmp 2>/dev/null || true  # machine-scan: allow
    export TMPDIR="${TMPDIR:-/mnt/data/caches/tmp}"  # machine-scan: allow
    umask 002  # новый кэш пишется группой, доступен и root, и runner
    avail_mb="$(df -Pm "$target_parent" 2>/dev/null | awk 'NR==2{print $4}')"
    if [ "${avail_mb:-0}" -lt "${N2S_MIN_FREE_MB:-5120}" ]; then
      echo "ПРОВАЛ: мало места под $target_parent: ${avail_mb:-?} MB < ${N2S_MIN_FREE_MB:-5120} MB"
      FAILED+=("диск")
    fi
    if [ "${avail_mb:-0}" -ge "${N2S_MIN_FREE_MB:-5120}" ]; then
      run "C7 cargo fmt --check"      bash -c 'cd rust && cargo fmt --all -- --check'
      run "C8 cargo clippy"           bash -c 'cd rust && cargo clippy --locked --all-targets -- -D warnings'
      # build.rs встраивает internal/server/compactweb: в чистом worktree её нет до сборки фронта
      if [ ! -d internal/server/compactweb ]; then
        if command -v npm >/dev/null; then
          run "C9 compactweb" bash -c 'cd frontend && { [ -d node_modules ] || npm ci --no-audit --no-fund; } && npm run build:compact'
        else
          echo "ПРОВАЛ: нет npm и internal/server/compactweb (нужен для C9)"; FAILED+=("npm")
        fi
      fi
      run "C9 compact-сборка"         bash -c 'cd rust && cargo check --locked --no-default-features --features nfqws2-strategy/compact -p nfqws2-strategy'
      run "C10 герметичные тесты"     bash -c 'cd rust && cargo test --locked -p nfqws2-core -p nfqws2-store -p nfqws2-awg-rules'
    fi
  fi
else
  echo "SKIP_RUST=1 — rust-проверки пропущены"
fi

if [ "${SKIP_FRONTEND:-0}" != "1" ]; then
  if ! command -v npm >/dev/null; then
    echo "ПРОВАЛ: npm не найден (нужен для полного гейта)"; FAILED+=("npm")
  else
    [ -d frontend/node_modules ] || run "npm ci" bash -c 'cd frontend && npm ci --no-audit --no-fund'
    run "C11 npm test"              bash -c 'cd frontend && npm test -- --run'
    run "C11 frontend build:compact" bash -c 'cd frontend && npm run build:compact'
  fi
else
  echo "SKIP_FRONTEND=1 — frontend-проверки пропущены"
fi

echo
if [ ${#FAILED[@]} -gt 0 ]; then
  printf 'ГЕЙТ КРАСНЫЙ: %s\n' "${FAILED[*]}"
  exit 1
fi
echo "ГЕЙТ ЗЕЛЁНЫЙ"
