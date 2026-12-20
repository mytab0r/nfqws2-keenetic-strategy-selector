# Короткие команды для агента и человека. Полный контекст — AGENTS.md.
.PHONY: check check-fast fmt hooks hygiene help

help:
	@sed -n '2,12p' Makefile

check:            ## полный гейт: гигиена + cargo + frontend (то же, что CI)
	@scripts/agent/check.sh

check-fast:       ## 10 секунд: гигиена, секреты, запретные пути, синтаксис
	@scripts/agent/check.sh --fast

hygiene:          ## только гигиена, без cargo/npm
	@python3 scripts/agent/hygiene.py --base $${BASE:-origin/n2s}

fmt:              ## привести rust к форматированию
	@cd rust && cargo fmt --all

hooks:            ## включить локальные git-хуки (.githooks)
	@scripts/agent/install-hooks.sh
