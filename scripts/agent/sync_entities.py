#!/usr/bin/env python3
"""Синхронизация сущностей процесса: openspec/changes → GitHub.

Источник истины — репозиторий (`openspec/changes/<slug>/`): epic = change,
story = раздел `## ...` в tasks.md, task = пункт `- [ ] N.M ...`.
GitHub issues/labels/milestones/Projects — отражение. См. docs/process-model.md.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATE = Path(os.environ.get("N2S_STATE", "/mnt/data/n2s-lab/agent-state"))  # machine-scan: allow — STATE раннера
MANAGED_START = "<!-- n2s:managed:start -->"
MANAGED_END = "<!-- n2s:managed:end -->"
TASK_RE = re.compile(r"^- \[([ xX])\]\s+(\d+(?:\.\d+)+)\s+(.*)$")
STORY_RE = re.compile(r"^##\s+(.+?)\s*$")
ANNOT_RE = re.compile(r"\{([^}]*)\}\s*$")


@dataclass
class Entity:
    kind: str  # epic | story | task
    slug: str
    key: str  # slug for epic, slug/N for story, slug/N.M for task
    title: str
    done: bool = False
    parent: str = ""
    labels: list[str] = field(default_factory=list)
    milestone: str = ""
    body: str = ""
    status: str = ""  # Projects v2 Status (Todo/In Progress/Done/...)
    depends_on: list[str] = field(default_factory=list)  # task-ключи, от которых зависит

    @property
    def marker(self) -> str:
        return f"<!-- n2s:entity kind={self.kind} slug={self.slug} key={self.key} -->"


def _annotations(text: str) -> tuple[str, dict[str, str]]:
    m = ANNOT_RE.search(text)
    if not m:
        return text.strip(), {}
    out = {}
    parts = m.group(1).split(",")
    merged: list[str] = []
    for part in parts:
        part = part.strip()
        if part and ":" in part:
            merged.append(part)
        elif merged:
            # значение с запятой (например dependsOn:a, b) продолжает предыдущий ключ
            merged[-1] += "," + part
    for part in merged:
        k, v = part.split(":", 1)
        out[k.strip()] = v.strip()
    return text[:m.start()].strip(), out


def _release(proposal: str) -> str:
    m = re.search(r"^release:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$", proposal, re.M)
    return m.group(1) if m else ""


def parse_change(root: Path, slug: str) -> list[Entity]:
    change = root / "openspec/changes" / slug
    proposal = (change / "proposal.md").read_text(encoding="utf-8") if (change / "proposal.md").exists() else ""
    tasks_path = change / "tasks.md"
    release = _release(proposal)
    entities = [Entity(kind="epic", slug=slug, key=slug, title=f"[epic] {slug}",
                       labels=["type:epic"], milestone=release)]
    if not tasks_path.exists():
        return entities
    story_key = ""
    cur: Entity | None = None
    for raw in tasks_path.read_text(encoding="utf-8").splitlines():
        hm = STORY_RE.match(raw)
        if hm:
            cur = None
            raw_heading = hm.group(1)
            title, ann = _annotations(raw_heading)
            nm = re.match(r"^(?:Фаза\s+)?(\d+)", title)
            num = nm.group(1) if nm else str(len([e for e in entities if e.kind == "story"]) + 1)
            story_key = f"{slug}/{num}"
            ent = Entity(kind="story", slug=slug, key=story_key, title=f"[story] {title}",
                         parent=slug, labels=["type:story"], milestone=release)
            ent.labels += [f"area:{ann['area']}"] if ann.get("area") else []
            entities.append(ent)
            continue
        tm = TASK_RE.match(raw)
        if tm:
            num = tm.group(2)
            title, ann = _annotations(tm.group(3))
            task_story = num.split(".")[0]
            key = f"{slug}/{num}"
            ent = Entity(kind="task", slug=slug, key=key, title=f"[task] {title}",
                         done=tm.group(1).lower() == "x", parent=f"{slug}/{task_story}",
                         labels=["type:task", "priority:" + ann.get("priority", "P2")],
                         milestone=release if False else release,
                         status=ann.get("status", ""),
                         depends_on=[d.strip() for d in ann.get("dependsOn", "").split(",") if d.strip()])
            if ann.get("area"):
                ent.labels.append(f"area:{ann['area']}")
            cur = ent
            entities.append(ent)
            continue
        if cur is not None and raw.startswith((" ", "\t")) and raw.strip():
            extra, ann = _annotations(raw)
            cur.title += " " + extra
            if ann.get("priority") and f"priority:{ann['priority']}" not in cur.labels:
                cur.labels = [l for l in cur.labels if not l.startswith("priority:")]
                cur.labels.append(f"priority:{ann['priority']}")
            if ann.get("area") and f"area:{ann['area']}" not in cur.labels:
                cur.labels.append(f"area:{ann['area']}")
    # story без задач (примечания вроде «Зависимости») — не сущность процесса
    story_keys = {e.parent for e in entities if e.kind == "task"}
    entities = [e for e in entities if e.kind != "story" or e.key in story_keys]
    # story/epic завершены, когда отмечены все их задачи
    for e in entities:
        if e.kind == "task":
            continue
        tasks = [t for t in entities if t.kind == "task" and (
            t.parent == e.key if e.kind == "story" else t.slug == e.slug)]
        e.done = all(t.done for t in tasks)
    for e in entities:
        e.title = " ".join(e.title.split())
        if len(e.title) > 256:  # GitHub: максимум 256 символов
            e.title = e.title[:255].rstrip() + "…"
    return entities


def all_entities(root: Path) -> list[Entity]:
    base = root / "openspec/changes"
    out: list[Entity] = []
    if not base.exists():
        return out
    for d in sorted(p for p in base.iterdir() if p.is_dir()):
        out.extend(parse_change(root, d.name))
    return out


def managed_block(ent: Entity, numbers: dict[str, int]) -> str:
    lines = [MANAGED_START, ent.marker, f"Источник: `openspec/changes/{ent.slug}/tasks.md`"]
    if ent.parent and ent.parent in numbers:
        kind = "Epic" if ent.kind != "epic" and ent.parent == ent.slug else "Story"
        lines.append(f"{kind}: #{numbers[ent.parent]}")
    for l in ent.labels:
        if l.startswith(("priority:", "area:")):
            k, v = l.split(":", 1)
            lines.append(f"{k.capitalize()}: {v}")
    if ent.milestone:
        lines.append(f"Release: {ent.milestone}")
    if ent.status:
        lines.append(f"Status: {ent.status}")
    if ent.depends_on:
        lines.append(f"DependsOn: {', '.join(ent.depends_on)}")
    lines.append(MANAGED_END)
    return "\n".join(lines)


def merge_body(old: str, block: str) -> str:
    if MANAGED_START in old and MANAGED_END in old:
        pre = old.split(MANAGED_START, 1)[0]
        post = old.split(MANAGED_END, 1)[1].lstrip("\n")
        return pre + block + ("\n" + post if post else "")
    return (old.rstrip() + "\n\n" if old.strip() else "") + block


def marker_of(body: str) -> str | None:
    m = re.search(r"<!-- n2s:entity [^>]*-->", body or "")
    return m.group(0) if m else None


def project_fields(ent: Entity) -> dict[str, str]:
    """Поля Projects v2 для сущности (logical names; реальные имена полей проекта задаются владельцем).

    Лучшее-усилие: без scope `project` или без совпадения имён полей `gh` просто вернёт
    ошибку, а sync продолжит работу без полей (деградация, см. E-process-entities).
    """
    fields: dict[str, str] = {}
    fields["Status"] = "Done" if ent.done else "Todo"
    for l in ent.labels:
        if l.startswith("priority:"):
            fields["Priority"] = l.split(":", 1)[1]
        elif l.startswith("severity:"):
            fields["Severity"] = l.split(":", 1)[1]
    if ent.parent:
        fields["Epic/Story"] = ent.parent
    return fields


class Gh:
    """Адаптер GitHub через gh CLI. Только вызовы, которые реально нужны sync."""

    def __init__(self, repo: str):
        self.repo = repo

    def _run(self, args: list[str], check: bool = True) -> str:
        r = subprocess.run(["gh", *args], text=True, capture_output=True)
        if check and r.returncode != 0:
            raise RuntimeError(f"gh {' '.join(args)}: {r.stderr.strip()}")
        return r.stdout

    def whoami(self) -> str:
        return json.loads(self._run(["api", "user"]))["login"]

    def issues(self) -> list[dict]:
        out = self._run(["issue", "list", "--repo", self.repo, "--state", "all",
                         "--limit", "500", "--json",
                         "number,title,body,state,labels,milestone"])
        return json.loads(out)

    def labels(self) -> list[str]:
        out = self._run(["label", "list", "--repo", self.repo, "--limit", "200", "--json", "name"])
        return [l["name"] for l in json.loads(out)]

    def ensure_label(self, name: str) -> None:
        if name in ("type:epic", "type:story", "type:task", "type:bug", "type:chore"):
            color = "1d76db"
        elif name.startswith("priority:"):
            color = "b60205" if name.endswith(("P0", "P1")) else "fbca04"
        elif name.startswith("severity:"):
            color = "b60205" if name.endswith("blocker") else "d93f0b"
        elif name.startswith("area:"):
            color = "0e8a16"
        else:
            color = "ededed"
        self._run(["label", "create", name, "--repo", self.repo, "--color", color, "--force"])

    def ensure_milestone(self, title: str) -> None:
        r = subprocess.run(["gh", "api", f"repos/{self.repo}/milestones?state=all"],
                           text=True, capture_output=True)
        if r.returncode == 0 and any(m.get("title") == title for m in json.loads(r.stdout)):
            return
        self._run(["api", f"repos/{self.repo}/milestones", "-f", f"title={title}"])

    def create_issue(self, title: str, body: str, labels: list[str], milestone: str) -> int:
        args = ["issue", "create", "--repo", self.repo, "--title", title, "--body", body]
        for l in labels:
            args += ["--label", l]
        if milestone:
            args += ["--milestone", milestone]
        return int(self._run(args).strip().rsplit("/", 1)[-1])

    def update_issue(self, number: int, title: str | None, body: str | None,
                     labels: list[str] | None, milestone: str | None, close: bool | None) -> None:
        args = ["issue", "edit", str(number), "--repo", self.repo]
        if title is not None:
            args += ["--title", title]
        if body is not None:
            args += ["--body", body]
        if labels is not None:
            for l in labels:
                args += ["--add-label", l]
        if milestone:
            args += ["--milestone", milestone]
        if title is not None or body is not None or labels is not None or milestone:
            self._run(args)
        if close is True:
            self._run(["issue", "close", str(number), "--repo", self.repo, "--reason", "completed"])
        elif close is False:
            self._run(["issue", "reopen", str(number), "--repo", self.repo])

    def set_labels_exact(self, number: int, current: list[str], wanted: list[str]) -> None:
        args = ["issue", "edit", str(number), "--repo", self.repo]
        for l in wanted:
            if l not in current:
                args += ["--add-label", l]
        for l in current:
            if l not in wanted and not l.startswith("agent:") and l not in ("escalation", "status"):
                args += ["--remove-label", l]
        if len(args) > 5:
            self._run(args)

    def comment(self, number: int, body: str) -> None:
        self._run(["issue", "comment", str(number), "--repo", self.repo, "--body", body])

    def add_to_project(self, project: str, issue_number: int, fields: dict[str, str]) -> bool:
        """Projects v2 best-effort; False если scope project недоступен.

        Добавление в проект критично; заполнение полей — нет: без известных
        идентификаторов полей проекта (fieldId) или при отсутствии scope `project`
        шаг пропускается, а sync продолжается.
        """
        if not project:
            return False
        r = subprocess.run(["gh", "project", "item-add", project,
                            "--owner", self.repo.split("/")[0],
                            "--url", f"https://github.com/{self.repo}/issues/{issue_number}",
                            "--format", "json"], text=True, capture_output=True)
        if r.returncode != 0:
            return False
        try:
            item = json.loads(r.stdout or "{}").get("id", "")
        except json.JSONDecodeError:
            return True
        if not item:
            return True
        for name, value in fields.items():
            fr = self._run(["api", "graphql", "-f",
                            "query=mutation($projectId:ID!,$itemId:ID!,$fieldId:String!,$value:String!){"
                            "updateProjectV2FieldValue(input:{projectId:$projectId,itemId:$itemId,"
                            "fieldId:$fieldId,value:{\\\"text\\\":$value}}){clientMutationId}}",
                            "projectId", project, "itemId", item,
                            "fieldId", name, "value", value],
                           check=False)
            if fr.returncode != 0:
                return False
        return True


def plan_ops(entities: list[Entity], existing: list[dict]) -> tuple[list[dict], dict[str, int]]:
    """Диф: какие issue создать/обновить/закрыть. Все операции идемпотентны."""
    by_marker = {marker_of(i.get("body", "")): i for i in existing if marker_of(i.get("body", ""))}
    # известные номера для ссылок: из marker
    numbers: dict[str, int] = {}
    for i in existing:
        mk = marker_of(i.get("body", ""))
        if mk:
            km = re.search(r"key=(\S+)", mk)
            if km:
                numbers[km.group(1)] = i["number"]
    ops: list[dict] = []
    for ent in entities:
        old = by_marker.get(ent.marker)
        block = managed_block(ent, numbers)
        if old is None:
            ops.append({"op": "create", "entity": ent, "body": block})
            # номер будущего issue неизвестен до apply; parent-ссылка добавится при следующем sync
            continue
        old_labels = sorted(l["name"] for l in old.get("labels", []))
        # agent:*/escalation/status ведёт конвейер, sync их не трогает и не должен
        # считать расхождением — иначе labels-операция повторяется вечно
        managed_old = [l for l in old_labels
                       if not l.startswith("agent:") and l not in ("escalation", "status")]
        wanted = sorted(set(ent.labels))
        body = merge_body(old.get("body", ""), block)
        old_ms = (old.get("milestone") or {}).get("title", "") if isinstance(old.get("milestone"), dict) else ""
        if old.get("title") != ent.title:
            ops.append({"op": "update", "number": old["number"], "entity": ent, "field": "title", "title": ent.title})
        if old.get("body", "") != body:
            ops.append({"op": "update", "number": old["number"], "entity": ent, "field": "body", "body": body})
        if managed_old != wanted:
            ops.append({"op": "labels", "number": old["number"], "entity": ent,
                        "labels": wanted, "current": old_labels})
        if ent.milestone and old_ms != ent.milestone:
            ops.append({"op": "milestone", "number": old["number"], "entity": ent, "milestone": ent.milestone})
        is_open = old.get("state", "OPEN").upper() == "OPEN"
        if ent.done and is_open:
            ops.append({"op": "close", "number": old["number"], "entity": ent})
        elif not ent.done and not is_open:
            ops.append({"op": "reopen", "number": old["number"], "entity": ent})
    return ops, numbers


def timeline(event: dict, state_dir: Path | None = None, apply: bool = False) -> None:
    if not apply:
        return
    state_dir = state_dir or STATE
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        rec = {"ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **event}
        with (state_dir / "timeline.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError as exc:
        print(f"n2s timeline: cannot write state to {state_dir}: {exc}", file=sys.stderr)


def apply_ops(ops: list[dict], gh: Gh, apply: bool, project: str = "") -> dict:
    summary = {"create": 0, "update": 0, "close": 0, "reopen": 0, "labels": 0, "milestone": 0, "project": 0}
    for o in ops:
        key = "update" if o["op"] == "update" else o["op"]
        summary[key] = summary.get(key, 0) + 1
        if not apply:
            continue
        ent: Entity = o["entity"]
        for l in ent.labels:
            gh.ensure_label(l)
        if ent.milestone:
            gh.ensure_milestone(ent.milestone)
        if o["op"] == "create":
            n = gh.create_issue(ent.title, o["body"], sorted(set(ent.labels)), ent.milestone)
            timeline({"issue": n, "entity": ent.key, "event": "created"}, apply=apply)
            if project and gh.add_to_project(project, n, project_fields(ent)):
                summary["project"] += 1
            if ent.done:
                gh.update_issue(n, None, None, None, None, True)
                timeline({"issue": n, "entity": ent.key, "event": "close"}, apply=apply)
        elif o["op"] == "update":
            if o["field"] == "title":
                gh.update_issue(o["number"], title=o["title"], body=None, labels=None, milestone=None, close=None)
            else:
                gh.update_issue(o["number"], title=None, body=o["body"], labels=None, milestone=None, close=None)
        elif o["op"] == "labels":
            gh.set_labels_exact(o["number"], o["current"], o["labels"])
        elif o["op"] == "milestone":
            gh.update_issue(o["number"], None, None, None, o["milestone"], None)
        elif o["op"] in ("close", "reopen"):
            gh.update_issue(o["number"], None, None, None, None, o["op"] == "close")
            timeline({"issue": o["number"], "entity": ent.key, "event": o["op"]}, apply=apply)
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--repo", default="mytab0r/nfqws2-keenetic-strategy-selector")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--project", default=os.environ.get("N2S_PROJECT_NUMBER", ""))
    ap.add_argument("--require-project", action="store_true")
    args = ap.parse_args(argv)
    if args.require_project and not args.project:
        print("project scope/number недоступен: N2S_PROJECT_NUMBER не задан", file=sys.stderr)
        return 1
    root = Path(args.root)
    entities = all_entities(root)
    gh = Gh(args.repo)
    existing = gh.issues()
    ops, _ = plan_ops(entities, existing)
    for o in ops:
        print(f"{'APPLY' if args.apply else 'PLAN'} {o['op']:9} {o['entity'].key}: {o['entity'].title}")
    summary = apply_ops(ops, gh, args.apply, args.project if args.apply else "")
    print(json.dumps({"entities": len(entities), "ops": len(ops), **summary}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
