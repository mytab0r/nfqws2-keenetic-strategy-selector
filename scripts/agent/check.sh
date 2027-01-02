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

# Path-aware scope как в CI (scripts/ci-scope.py): не гоняем rust-сборку без
# изменений в rust/ и frontend-тесты без frontend/. Учитываем и грязное дерево
# (раннер зовёт полный гейт до коммита). Неизвестный путь → полный прогон.
scope_rust=true; scope_frontend=true
scope_out="$("$PY" - "${BASE:-origin/n2s}" <<'PYEOF'
import importlib.util, subprocess, sys
spec = importlib.util.spec_from_file_location("ci_scope", "scripts/ci-scope.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
mb = subprocess.run(["git", "merge-base", sys.argv[1], "HEAD"], capture_output=True, text=True)
base = mb.stdout.strip() or sys.argv[1]
r = subprocess.run(["git", "diff", "--name-only", base], capture_output=True, text=True)
paths = [l for l in r.stdout.splitlines() if l.strip()] if r.returncode == 0 else None
s = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True)
if paths is not None:
    for line in s.stdout.splitlines():
        p = line[3:].strip().strip('"')
        paths.append(p.split(" -> ")[-1])
    res = m.classify(paths)
else:
    res = {"rust": True, "frontend": True}
print("scope_rust=%s scope_frontend=%s" % (str(res["rust"]).lower(), str(res["frontend"]).lower()))
PYEOF
)" || scope_out="scope_rust=true scope_frontend=true"
eval "$scope_out"
[ "$scope_rust" = true ] || echo "rust не изменён — rust-проверки пропущены (path-aware)"
[ "$scope_frontend" = true ] || echo "frontend не изменён — frontend-проверки пропущены (path-aware)"

if [ "${SKIP_RUST:-0}" != "1" ] && [ "$scope_rust" = true ]; then
  if ! command -v cargo >/dev/null; then
    echo "ПРОВАЛ: cargo не найден (нужен для полного гейта)"; FAILED+=("cargo")
  else
    . "$ROOT/scripts/agent/cargo-target.sh"
    export CARGO_TARGET_DIR="$(cargo_target_for "$ROOT")"
    export CARGO_INCREMENTAL=0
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
      run "C10 герметичные тесты"     bash -c 'cd rust && cargo test --locked -p nfqws2-core -p nfqws2-store -p nfqws2-awg-rules -p nfqws2-proxy -p nfqws2-awg-profile -p nfqws2-strategy'
    fi
  fi
elif [ "${SKIP_RUST:-0}" = "1" ]; then
  echo "SKIP_RUST=1 — rust-проверки пропущены"
fi

if [ "${SKIP_FRONTEND:-0}" != "1" ] && [ "$scope_frontend" = true ]; then
  if ! command -v npm >/dev/null; then
    echo "ПРОВАЛ: npm не найден (нужен для полного гейта)"; FAILED+=("npm")
  else
    [ -d frontend/node_modules ] || run "npm ci" bash -c 'cd frontend && npm ci --no-audit --no-fund'
    run "C11 npm test"              bash -c 'cd frontend && npm test -- --run'
    run "C11 frontend build:compact" bash -c 'cd frontend && npm run build:compact'
  fi
elif [ "${SKIP_FRONTEND:-0}" = "1" ]; then
  echo "SKIP_FRONTEND=1 — frontend-проверки пропущены"
fi

echo
if [ ${#FAILED[@]} -gt 0 ]; then
  printf 'ГЕЙТ КРАСНЫЙ: %s\n' "${FAILED[*]}"
  exit 1
fi
echo "ГЕЙТ ЗЕЛЁНЫЙ"
