#!/bin/sh
# Убедиться, что amneziawg-go (сокеты и Go-хуки) удалён из packaging/install.sh
# (задача 2.4.1 change rust-awg-selfheal). cleanup_go_hooks() и её вызов
# должны быть выпилены из инсталлятора.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if grep -q 'cleanup_go_hooks' "$script_dir/install.sh"; then
  echo "cleanup_go_hooks still present in install.sh (amneziawg-go hooks not removed)" >&2
  exit 1
fi
sh -n "$script_dir/install.sh"
printf 'install.sh: amneziawg-go sockets and Go hooks removed\n'
