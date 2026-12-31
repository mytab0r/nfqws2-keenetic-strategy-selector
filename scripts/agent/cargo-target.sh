# Target-каталог cargo, привязанный к пути worktree.
#
# cargo не отличает артефакты разных worktree: бинарь с env!("CARGO_MANIFEST_DIR")
# из одного дерева переиспользуется в другом и ищет фикстуры по чужому пути
# (C10 падал: nfqws2_core искал tests/fixtures/proc в удалённом worktree).
cargo_target_for() {  # <worktree-root>
  # N2S_CARGO_CACHE по умолчанию /mnt/data/caches/n2s-target  # machine-scan: allow
  local base="${N2S_CARGO_CACHE:-/mnt/data/caches/n2s-target}"  # machine-scan: allow
  printf '%s/wt-%s' "$base" "$(printf '%s' "$1" | sha1sum | cut -c1-10)"
}
