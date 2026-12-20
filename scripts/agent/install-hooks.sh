#!/usr/bin/env bash
# Включает хуки репозитория для этого клона.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
git config core.hooksPath .githooks
echo "Хуки включены: $(git config core.hooksPath)"
