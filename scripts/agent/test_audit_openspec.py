#!/usr/bin/env python3
"""Самопроверка audit_openspec: следующая задача change попадает в очередь,
задача «по команде владельца» — нет, id включает номер задачи.

  python3 scripts/agent/test_audit_openspec.py
"""
import sys, tempfile, textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit  # noqa: E402

def run(tasks: str) -> list[dict]:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        ch = root / "openspec" / "changes" / "demo"
        ch.mkdir(parents=True)
        (ch / "tasks.md").write_text(textwrap.dedent(tasks))
        (ch / "design.md").write_text("# design\n")
        old_root, old_f = audit.ROOT, audit.findings
        audit.ROOT, audit.findings = root, []
        try:
            audit.audit_openspec()
            return [f for f in audit.findings if f["id"].startswith("openspec.next.")]
        finally:
            audit.ROOT, audit.findings = old_root, old_f

# 1) первая невыполненная задача — в очередь, id с номером
got = run("""- [x] 1.1 Сделано
- [ ] 1.2 Сделать X. Проверка: cargo test.
- [ ] 1.3 Сделать Y.
""")
assert len(got) == 1, got
assert got[0]["id"] == "openspec.next.demo.1-2", got[0]["id"]
assert "Сделать X" in got[0]["hint"], got[0]["hint"]

# 2) задача только по команде владельца — не берётся
got = run("""- [x] 1.1 Сделано
- [ ] 3.4 Живой роутер. *Только по отдельной команде владельца.*
- [ ] 4.1 Чистка кода.
""")
assert len(got) == 1 and got[0]["id"] == "openspec.next.demo.4-1", got

# 3) всё закрыто — ничего
assert run("- [x] 1.1 Готово\n- [x] 1.2 Готово\n") == []

# 4) "owner-маркер" как технический термин не блокирует задачу
got = run("""- [x] 1.1 Сделано
- [ ] 1.4 Лечения. Тест: сокет без owner-маркера -> удаление вместе с `awgN`.
- [ ] 1.5 Ручные.
""")
assert len(got) == 1 and got[0]["id"] == "openspec.next.demo.1-4", got

# 5) тех. термин «владельца» (не команда владельца) проходит в очередь
got = run("""- [x] 1.1 Сделано
- [ ] 1.4 Проверка занятости сокета и маркера владельца; чужой интерфейс -> ошибка.
- [ ] 1.5 Ручные.
""")
assert len(got) == 1 and got[0]["id"] == "openspec.next.demo.1-4", got

print("OK: audit_openspec")
