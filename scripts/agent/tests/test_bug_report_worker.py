#!/usr/bin/env python3
"""Тесты Cloudflare Worker bug-reporting 2.1: allowlist, fingerprint, лимиты, дедуп, секреты."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
WORKER_DIR = ROOT / "scripts" / "agent" / "bug_report_worker"
WORKER = WORKER_DIR / "worker.js"

PAT_VALUE = "test-pat-value"
NOW = 1700006400  # начало суток UTC, удобно для окон лимитов
IP = "203.0.113.7"
SIG = "Crash on start 123"
FP = hashlib.sha256(("panel\n" + "crash on start #").encode()).hexdigest()
PAYLOAD = {
    "subsystem": "panel",
    "signature": SIG,
    "version": "2.1.6",
    "platform": "keenetic",
    "severity": "major",
}

HARNESS = r"""
const workerUrl = process.env.WORKER_URL;
const { default: worker } = await import(workerUrl);
const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const input = JSON.parse(Buffer.concat(chunks).toString("utf8"));

class FakeKV {
  constructor() { this.map = new Map(); this.puts = []; this.fail = false; }
  async get(k) { if (this.fail) throw new Error("kv down"); return this.map.has(k) ? this.map.get(k) : null; }
  async put(k, v, opts) {
    if (this.fail) throw new Error("kv down");
    this.map.set(k, v);
    this.puts.push({ key: k, value: v, opts });
  }
}

const kv = new FakeKV();
if (input.kvFail) kv.fail = true;
const state = {
  now: input.now ?? 1700006400000,
  list: input.list ?? [],
  listStatus: input.listStatus ?? 200,
  createStatus: input.createStatus ?? 201,
  commentStatus: input.commentStatus ?? 201,
  patchStatus: input.patchStatus ?? 200,
  calls: [],
};
Date.now = () => state.now;
globalThis.fetch = async (url, opts = {}) => {
  const method = (opts.method || "GET").toUpperCase();
  const call = {
    url: String(url),
    method,
    headers: opts.headers || {},
    body: opts.body ? JSON.parse(opts.body) : null,
  };
  state.calls.push(call);
  const reply = (status, data) =>
    new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
  if (method === "GET" && String(url).includes("/issues?")) return reply(state.listStatus, state.list);
  if (method === "POST" && /\/issues$/.test(String(url))) return reply(state.createStatus, { number: 77 });
  if (method === "POST" && /\/comments$/.test(String(url))) return reply(state.commentStatus, { id: 1 });
  if (method === "PATCH" && /\/issues\/\d+$/.test(String(url))) return reply(state.patchStatus, { number: 5 });
  throw new Error(`unexpected fetch ${method} ${url}`);
};

const env = {
  GITHUB_REPO: input.repo ?? "o/r",
  RATE_KV: kv,
  MAX_PER_IP: input.maxPerIp,
  MAX_GLOBAL_DAILY: input.maxGlobal,
};
env["GITHUB_TOKEN"] = input.pat;
if (input.noKv) env.RATE_KV = undefined;
if (input.noPat) delete env.GITHUB_TOKEN;

const responses = [];
for (const req of input.requests ?? []) {
  if (req.now !== undefined) state.now = req.now;
  if (req.list !== undefined) state.list = req.list;
  if (req.listStatus !== undefined) state.listStatus = req.listStatus;
  if (req.kvFail !== undefined) kv.fail = req.kvFail;
  const before = state.calls.length;
  const headers = new Headers(req.headers || {});
  const init = { method: req.method || "POST", headers };
  if (req.body !== undefined) init.body = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
  const request = new Request("https://bug-report.worker.example/", init);
  try {
    const res = await worker.fetch(request, env);
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = text; }
    responses.push({ status: res.status, data, text, calls: state.calls.slice(before) });
  } catch (e) {
    responses.push({ error: String(e), calls: state.calls.slice(before) });
  }
}
process.stdout.write(JSON.stringify({
  responses,
  kvKeys: [...kv.map.keys()],
  kvValues: [...kv.map.values()],
  kvPuts: kv.puts,
}));
"""


def run_worker(requests, **opts):
    node = shutil.which("node")
    if not node:
        raise AssertionError("node не установлен — Worker-тест невозможен")
    data = {"pat": PAT_VALUE, "now": NOW * 1000, "requests": requests}
    data.update(opts)
    env = os.environ.copy()
    env["WORKER_URL"] = WORKER.as_uri()
    proc = subprocess.run(
        [node, "--input-type=module", "-e", HARNESS],
        input=json.dumps(data), capture_output=True, text=True, env=env, timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(f"node harness failed: {proc.stderr[-1500:]}")
    return json.loads(proc.stdout)


def req(payload=None, ip=IP, **extra):
    item = {"headers": {"CF-Connecting-IP": ip}}
    if payload is not None:
        item["body"] = payload
    item.update(extra)
    return item


def post(payload, **opts):
    out = run_worker([req(payload)], **opts)
    return out, out["responses"][0]


class ValidationTest(unittest.TestCase):
    def test_unknown_field_rejected_before_github(self):
        out, resp = post({**PAYLOAD, "awg": {"private_key": "x"}})
        self.assertEqual(resp["status"], 400)
        self.assertIn("allowlist", resp["data"]["error"])
        self.assertEqual(resp["calls"], [])
        self.assertEqual(out["kvKeys"], [])

    def test_required_fields_and_severity(self):
        _, no_sig = post({k: v for k, v in PAYLOAD.items() if k != "signature"})
        self.assertEqual(no_sig["status"], 400)
        _, bad_sev = post({**PAYLOAD, "severity": "critical"})
        self.assertEqual(bad_sev["status"], 400)
        _, not_json = post("not json")
        self.assertEqual(not_json["status"], 400)
        _, arr = post([PAYLOAD])
        self.assertEqual(arr["status"], 400)

    def test_comment_requires_consent(self):
        _, no_consent = post({**PAYLOAD, "comment": "упало на старте"})
        self.assertEqual(no_consent["status"], 400)
        self.assertIn("consent", no_consent["data"]["error"])
        _, ok = post({**PAYLOAD, "comment": "упало на старте", "consent": True})
        self.assertEqual(ok["status"], 201)
        create = [c for c in ok["calls"] if c["method"] == "POST" and c["url"].endswith("/issues")][0]
        self.assertIn("упало на старте", create["body"]["body"])

    def test_oversize_and_method(self):
        _, big = post({**PAYLOAD, "signature": "x" * 20000})
        self.assertEqual(big["status"], 413)
        out = run_worker([{"method": "GET", "headers": {"CF-Connecting-IP": IP}}])
        self.assertEqual(out["responses"][0]["status"], 405)

    def test_secret_like_content_rejected(self):
        pem = "-----" + "BEGIN PRIVATE KEY" + "-----"
        _, r1 = post({**PAYLOAD, "comment": pem, "consent": True})
        self.assertEqual(r1["status"], 400)
        gh_like = "ghp_" + "A" * 24
        _, r2 = post({**PAYLOAD, "signature": "auth " + gh_like})
        self.assertEqual(r2["status"], 400)
        self.assertEqual(r2["calls"], [])
        # subsystem тоже проверяется на секреты
        _, r3 = post({**PAYLOAD, "subsystem": pem, "signature": "sig"})
        self.assertEqual(r3["status"], 400)
        self.assertEqual(r3["calls"], [])


class PrivacyTest(unittest.TestCase):
    def test_domains_ips_urls_redacted_in_issue(self):
        comment = "домен hidden-host.example и 198.51.100.23 https://hidden-host.example/path"
        out, resp = post({**PAYLOAD, "comment": comment, "consent": True})
        self.assertEqual(resp["status"], 201)
        create = [c for c in resp["calls"] if c["method"] == "POST"][0]
        body = create["body"]["body"]
        self.assertNotIn("hidden-host.example", body)
        self.assertNotIn("198.51.100.23", body)
        self.assertIn("[domain]", body)
        self.assertIn("[ip]", body)
        self.assertIn("[url]", body)
        joined = "\n".join(out["kvKeys"] + out["kvValues"])
        self.assertNotIn(IP, joined)
        self.assertNotIn("198.51.100.23", joined)

    def test_pat_only_in_github_header_not_in_response(self):
        _, resp = post(PAYLOAD)
        self.assertEqual(resp["status"], 201)
        self.assertNotIn(PAT_VALUE, resp["text"])
        for call in resp["calls"]:
            self.assertEqual(call["headers"]["Authorization"], "Bearer " + PAT_VALUE)

    def test_subsystem_redacted_in_issue(self):
        out, resp = post({**PAYLOAD, "subsystem": "panel at hidden-host.example and 198.51.100.23"})
        self.assertEqual(resp["status"], 201)
        create = [c for c in resp["calls"] if c["method"] == "POST"][0]
        body = create["body"]["body"]
        self.assertNotIn("hidden-host.example", body)
        self.assertNotIn("198.51.100.23", body)
        self.assertIn("[domain]", body)
        self.assertIn("[ip]", body)
        joined = "\n".join(out["kvKeys"] + out["kvValues"])
        self.assertNotIn(IP, joined)
        self.assertNotIn("198.51.100.23", joined)

    def test_fingerprint_uses_redacted_subsystem(self):
        # fingerprint считается по редуцированному subsystem, а не сырому
        import hashlib as _hashlib
        sub_redacted = "panel at [domain]"
        sig_norm = "crash on start #"
        expected = _hashlib.sha256(
            (sub_redacted + "\n" + sig_norm).encode()
        ).hexdigest()
        _, resp = post({**PAYLOAD, "subsystem": "panel at hidden-host.example"})
        self.assertEqual(resp["status"], 201)
        create = [c for c in resp["calls"] if c["method"] == "POST"][0]
        self.assertIn(f"<!-- n2s-fingerprint: {expected} -->", create["body"]["body"])


class FingerprintDedupTest(unittest.TestCase):
    def test_created_issue_has_marker_and_labels(self):
        _, resp = post(PAYLOAD)
        self.assertEqual(resp["status"], 201)
        self.assertEqual(resp["data"], {"ok": True, "issue": 77, "duplicate": False})
        get_call, create_call = resp["calls"]
        self.assertEqual(get_call["method"], "GET")
        self.assertIn("/repos/o/r/issues?state=all", get_call["url"])
        payload = create_call["body"]
        self.assertEqual(payload["labels"], ["type:bug", "priority:P2", "severity:major"])
        self.assertIn(f"<!-- n2s-fingerprint: {FP} -->", payload["body"])
        self.assertIn("### Подсистема\npanel\n", payload["body"])
        self.assertIn(f"### Сигнатура ошибки\n{SIG}\n", payload["body"])
        self.assertIn("### Что произошло", payload["body"])
        self.assertIn("2.1.6", payload["body"])

    def test_open_duplicate_gets_comment_not_new_issue(self):
        existing = [{"number": 42, "state": "open",
                     "body": f"текст\n<!-- n2s-fingerprint: {FP} -->"}]
        out, resp = post(PAYLOAD, list=existing)
        self.assertEqual(resp["status"], 200)
        self.assertEqual(resp["data"], {"ok": True, "issue": 42, "duplicate": True})
        creates = [c for c in resp["calls"] if c["method"] == "POST" and c["url"].endswith("/issues")]
        self.assertEqual(creates, [])
        comment = [c for c in resp["calls"] if c["url"].endswith("/issues/42/comments")][0]
        self.assertIn("Повторный авто-репорт", comment["body"]["body"])
        # один запрос, остальные не считаются (лимит max 5)
        self.assertEqual(len(out["responses"]), 1)

    def test_closed_duplicate_reopened(self):
        existing = [{"number": 42, "state": "closed", "body": f"<!-- n2s-fingerprint: {FP} -->"}]
        _, resp = post(PAYLOAD, list=existing)
        self.assertEqual(resp["status"], 200)
        patch = [c for c in resp["calls"] if c["method"] == "PATCH" and c["url"].endswith("/issues/42")]
        self.assertEqual(len(patch), 1)
        self.assertEqual(patch[0]["body"], {"state": "open"})

    def test_fail_closed_on_list_or_create_error(self):
        _, list_err = post(PAYLOAD, listStatus=500)
        self.assertEqual(list_err["status"], 502)
        self.assertEqual([c for c in list_err["calls"] if c["method"] == "POST"], [])
        _, create_err = post(PAYLOAD, createStatus=403)
        self.assertEqual(create_err["status"], 502)
        self.assertEqual(create_err["data"]["error"], "github api error")
        self.assertNotIn(PAT_VALUE, create_err["text"])

    def test_missing_pat_or_kv_fail_closed(self):
        _, no_pat = post(PAYLOAD, noPat=True)
        self.assertEqual(no_pat["status"], 503)
        self.assertEqual(no_pat["calls"], [])
        _, no_kv = post(PAYLOAD, noKv=True)
        self.assertEqual(no_kv["status"], 503)
        self.assertEqual(no_kv["calls"], [])


class RateLimitTest(unittest.TestCase):
    def test_per_ip_limit_and_other_ip_allowed(self):
        out = run_worker([req(PAYLOAD), req(PAYLOAD), req(PAYLOAD), req(PAYLOAD, ip="203.0.113.8")],
                         maxPerIp=2, maxGlobal=10)
        self.assertEqual([r["status"] for r in out["responses"]], [201, 201, 429, 201])
        self.assertEqual(out["responses"][2]["calls"], [])

    def test_global_daily_quota(self):
        out = run_worker([req(PAYLOAD, ip="203.0.113.7"), req(PAYLOAD, ip="203.0.113.8"),
                          req(PAYLOAD, ip="203.0.113.9")], maxPerIp=10, maxGlobal=2)
        self.assertEqual([r["status"] for r in out["responses"]], [201, 201, 429])

    def test_hour_window_resets_ip_limit(self):
        out = run_worker([
            req(PAYLOAD, now=NOW * 1000),
            req(PAYLOAD, now=(NOW + 60) * 1000),
            req(PAYLOAD, now=(NOW + 3600) * 1000),
        ], maxPerIp=1, maxGlobal=10)
        self.assertEqual([r["status"] for r in out["responses"]], [201, 429, 201])

    def test_kv_stores_hash_not_ip(self):
        out = run_worker([req(PAYLOAD)], maxPerIp=5, maxGlobal=5)
        self.assertEqual(out["responses"][0]["status"], 201)
        self.assertTrue(out["kvKeys"])
        self.assertTrue(all(k.startswith("rl:") for k in out["kvKeys"]))
        self.assertNotIn(IP, "\n".join(out["kvKeys"] + out["kvValues"]))
        self.assertTrue(all("expirationTtl" in p["opts"] for p in out["kvPuts"]))

    def test_kv_failure_fail_closed(self):
        _, resp = post(PAYLOAD, kvFail=True)
        self.assertEqual(resp["status"], 503)
        self.assertEqual(resp["calls"], [])


class DeployConfigTest(unittest.TestCase):
    def test_wrangler_has_no_pat_and_documents_secret(self):
        text = (WORKER_DIR / "wrangler.toml").read_text()
        self.assertIn('main = "worker.js"', text)
        self.assertIsNone(re.search(r"^\s*GITHUB_TOKEN\s*=", text, re.M))
        self.assertIn("wrangler secret put GITHUB_TOKEN", text)
        self.assertIn("RATE_KV", text)


if __name__ == "__main__":
    unittest.main()
