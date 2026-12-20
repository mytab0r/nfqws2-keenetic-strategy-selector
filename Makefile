# Короткие команды для агента и человека. Полный контекст — AGENTS.md.
.PHONY: check check-fast fmt hooks hygiene help audit packet queue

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

audit:            ## детерминированный аудит репозитория (без LLM)
	@python3 scripts/agent/audit.py

packet:           ## пакет задачи из находки: make packet F=openspec.nodesign.mihomo-rust
	@python3 scripts/agent/task_packet.py --finding $(F)

queue:            ## показать очередь агента (issue с меткой agent:queue)
	@python3 scripts/agent/runner.py list

hooks:            ## включить локальные git-хуки (.githooks)
	@scripts/agent/install-hooks.sh
