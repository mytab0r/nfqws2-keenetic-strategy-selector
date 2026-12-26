// Cloudflare Worker: авто-репорт багов из панели → GitHub issue (change bug-reporting 2.1).
//
// Bindings:
//   GITHUB_TOKEN (secret) — fine-grained PAT, issues: write только этот репо
//   GITHUB_REPO  (var)    — "owner/repo"
//   RATE_KV      (KV)     — счётчики лимитов; хранятся только хеши, не IP
//   RATE_SALT    (secret, опц.) — соль для transient hash(IP); иначе соль = GITHUB_TOKEN
//   MAX_PER_IP (5/час), MAX_GLOBAL_DAILY (50/сутки) — опциональные переопределения

const API = "https://api.github.com";
const MAX_BODY_BYTES = 16 * 1024;
const PER_IP_LIMIT = 5;
const GLOBAL_DAILY_LIMIT = 50;
const IP_WINDOW_SEC = 3600;
const GLOBAL_WINDOW_SEC = 86400;
const ALLOWED_FIELDS = new Set([
  "subsystem", "signature", "version", "platform", "severity", "comment", "consent",
]);
const SEVERITIES = new Set(["blocker", "major", "minor"]);
const SEVERITY_PRIORITY = { blocker: "P1", major: "P2", minor: "P3" };
const SEVERITY_RANK = { minor: 1, major: 2, blocker: 3 };
const DUP_TTL_SEC = 180 * 86400;
const SECRET_PATTERNS = [
  new RegExp("-{5}BEGIN [A-Z ]*PRIVATE KEY-{5}"),
  /"(?:private_key|preshared_key|header_protection_key|password|passwd|token|secret|api_key)"\s*:/i,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /\bsk-[A-Za-z0-9_-]{20,}\b/,
  /\bBearer\s+\S{8,}/,
];

const enc = new TextEncoder();

async function sha256hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function normalize(text) {
  return text.toLowerCase().replace(/\d+/g, "#").replace(/\s+/g, " ").trim();
}

export async function fingerprintOf(subsystem, signature) {
  return sha256hex(`${subsystem}\n${normalize(signature)}`);
}

// Пользовательские домены/IP/URL не уходят в GitHub.
export function redact(text) {
  return text
    .replace(/https?:\/\/[^\s]+/g, "[url]")
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[ip]")
    .replace(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g, "[ip]")
    .replace(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi, "[domain]");
}

function validate(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { error: "body must be a JSON object" };
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_FIELDS.has(key)) {
      return { error: `field not in allowlist: ${String(key).slice(0, 40)}` };
    }
  }
  for (const [key, value] of Object.entries(raw)) {
    if (key === "consent") {
      if (typeof value !== "boolean") return { error: "consent must be boolean" };
    } else if (typeof value !== "string") {
      return { error: `${key} must be a string` };
    }
  }
  const subsystem = (raw.subsystem || "").trim();
  const signatureRaw = (raw.signature || "").trim();
  const version = (raw.version || "").trim() || "неизвестно";
  const platform = (raw.platform || "").trim() || "неизвестно";
  const severity = (raw.severity || "major").trim();
  const commentRaw = (raw.comment || "").trim();

  if (!subsystem || subsystem.length > 64) return { error: "subsystem: 1..64 chars required" };
  if (!signatureRaw || signatureRaw.length > 512) return { error: "signature: 1..512 chars required" };
  if (version.length > 64 || platform.length > 64) return { error: "version/platform too long" };
  if (!SEVERITIES.has(severity)) return { error: "severity must be blocker|major|minor" };
  if (commentRaw.length > 4000) return { error: "comment too long" };
  if (commentRaw && raw.consent !== true) return { error: "comment requires consent=true" };

  for (const text of [subsystem, signatureRaw, version, platform, severity, commentRaw]) {
    if (SECRET_PATTERNS.some((rx) => rx.test(text))) {
      return { error: "payload contains forbidden secret-like content" };
    }
  }
  return {
    payload: {
      subsystem: redact(subsystem),
      signature: redact(signatureRaw),
      version: redact(version),
      platform: redact(platform),
      severity,
      comment: redact(commentRaw),
    },
  };
}

function intEnv(value, fallback) {
  const n = parseInt(value, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

async function rateLimit(env, request, now) {
  if (!env.RATE_KV) return { status: 503, error: "rate limit store is not configured" };
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const salt = env.RATE_SALT || env.GITHUB_TOKEN || "";
  const ipKey = `rl:ip:${await sha256hex(`${salt}\n${ip}\n${Math.floor(now / IP_WINDOW_SEC)}`)}`;
  const globalKey = `rl:global:${Math.floor(now / GLOBAL_WINDOW_SEC)}`;

  let ipCount;
  let allCount;
  try {
    ipCount = Number((await env.RATE_KV.get(ipKey)) || 0);
    allCount = Number((await env.RATE_KV.get(globalKey)) || 0);
  } catch {
    return { status: 503, error: "rate limit store unavailable" };
  }
  if (ipCount >= intEnv(env.MAX_PER_IP, PER_IP_LIMIT)
      || allCount >= intEnv(env.MAX_GLOBAL_DAILY, GLOBAL_DAILY_LIMIT)) {
    return { status: 429, error: "rate limit exceeded" };
  }
  // shortcut: KV read-modify-write не атомарен между изолятами (лимит приблизительный),
  // точный лимит — Durable Object, если пойдёт спам.
  try {
    await env.RATE_KV.put(ipKey, String(ipCount + 1), { expirationTtl: IP_WINDOW_SEC + 60 });
    await env.RATE_KV.put(globalKey, String(allCount + 1), { expirationTtl: GLOBAL_WINDOW_SEC + 60 });
  } catch {
    return { status: 503, error: "rate limit store unavailable" };
  }
  return null;
}

function ghHeaders(patValue, jsonBody) {
  const headers = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "n2s-bug-report-worker",
  };
  headers.Authorization = "Bearer " + patValue;
  if (jsonBody) headers["Content-Type"] = "application/json";
  return headers;
}

async function findExisting(repo, fp, patValue, fetchImpl) {
  const res = await fetchImpl(`${API}/repos/${repo}/issues?state=all&per_page=100`, {
    headers: ghHeaders(patValue, false),
  });
  if (!res.ok) throw new Error(`list issues failed: ${res.status}`);
  const list = await res.json();
  if (!Array.isArray(list)) throw new Error("list issues: unexpected response");
  const markerRe = new RegExp(`<!--\\s*n2s-fingerprint:\\s*${fp}\\s*-->`);
  return list.find((i) => !i.pull_request && markerRe.test(String(i.body || ""))) || null;
}

async function createIssue(env, payload, fp, fetchImpl) {
  const title = `Баг: ${payload.subsystem}: ${payload.signature}`.slice(0, 120);
  const lines = [
    "### Подсистема", payload.subsystem, "",
    "### Сигнатура ошибки", payload.signature, "",
    "### Что произошло",
    `Автоматический отчёт из панели: версия ${payload.version}, платформа ${payload.platform}.`,
  ];
  if (payload.comment) lines.push("", payload.comment);
  lines.push("", `<!-- n2s-fingerprint: ${fp} -->`, "");
  const res = await fetchImpl(`${API}/repos/${env.GITHUB_REPO}/issues`, {
    method: "POST",
    headers: ghHeaders(env.GITHUB_TOKEN, true),
    body: JSON.stringify({
      title,
      body: lines.join("\n"),
      labels: ["type:bug", `priority:${SEVERITY_PRIORITY[payload.severity]}`, `severity:${payload.severity}`],
    }),
  });
  if (!res.ok) throw new Error(`create issue failed: ${res.status}`);
  const data = await res.json();
  return data.number;
}

async function bumpDuplicateCount(env, fp) {
  const key = `dup:${fp}`;
  try {
    const count = Number((await env.RATE_KV.get(key)) || 0) + 1;
    await env.RATE_KV.put(key, String(count), { expirationTtl: DUP_TTL_SEC });
    return count;
  } catch {
    return null;
  }
}

function mergedSeverityLabels(existing, payload) {
  if (!Array.isArray(existing.labels)) return null;
  const names = existing.labels.map((l) => (typeof l === "string" ? l : l.name)).filter(Boolean);
  const current = names.find((l) => l.startsWith("severity:"));
  if (current && (SEVERITY_RANK[current.slice("severity:".length)] || 0) >= SEVERITY_RANK[payload.severity]) {
    return null;
  }
  const rest = names.filter((l) => !l.startsWith("severity:") && !l.startsWith("priority:"));
  return [...rest, `severity:${payload.severity}`, `priority:${SEVERITY_PRIORITY[payload.severity]}`];
}

async function reportDuplicate(env, existing, payload, count, fetchImpl) {
  const number = existing.number;
  const text = `Повторный авто-репорт #${count}: версия ${payload.version}, платформа ${payload.platform}.`;
  const res = await fetchImpl(`${API}/repos/${env.GITHUB_REPO}/issues/${number}/comments`, {
    method: "POST",
    headers: ghHeaders(env.GITHUB_TOKEN, true),
    body: JSON.stringify({ body: text }),
  });
  if (!res.ok) throw new Error(`comment failed: ${res.status}`);
  const patchBody = {};
  const labels = mergedSeverityLabels(existing, payload);
  if (labels) patchBody.labels = labels;
  if (String(existing.state || "").toUpperCase() === "CLOSED") patchBody.state = "open";
  if (Object.keys(patchBody).length) {
    const patch = await fetchImpl(`${API}/repos/${env.GITHUB_REPO}/issues/${number}`, {
      method: "PATCH",
      headers: ghHeaders(env.GITHUB_TOKEN, true),
      body: JSON.stringify(patchBody),
    });
    if (!patch.ok) throw new Error(`update issue failed: ${patch.status}`);
  }
  return number;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export default {
  async fetch(request, env) {
    if (request.method !== "POST") return json({ ok: false, error: "method not allowed" }, 405);
    if (!env.GITHUB_TOKEN || !env.GITHUB_REPO) {
      return json({ ok: false, error: "worker is not configured" }, 503);
    }
    if (!env.RATE_KV) return json({ ok: false, error: "rate limit store is not configured" }, 503);

    const rawText = await request.text();
    if (enc.encode(rawText).length > MAX_BODY_BYTES) {
      return json({ ok: false, error: "payload too large" }, 413);
    }
    let raw;
    try {
      raw = JSON.parse(rawText);
    } catch {
      return json({ ok: false, error: "invalid JSON" }, 400);
    }
    const checked = validate(raw);
    if (checked.error) return json({ ok: false, error: checked.error }, 400);
    const payload = checked.payload;

    const limited = await rateLimit(env, request, Math.floor(Date.now() / 1000));
    if (limited) return json({ ok: false, error: limited.error }, limited.status);

    const fp = await fingerprintOf(payload.subsystem, payload.signature);
    try {
      const existing = await findExisting(env.GITHUB_REPO, fp, env.GITHUB_TOKEN, fetch);
      if (existing) {
        const count = await bumpDuplicateCount(env, fp);
        if (count === null) return json({ ok: false, error: "rate limit store unavailable" }, 503);
        const number = await reportDuplicate(env, existing, payload, count, fetch);
        return json({ ok: true, issue: number, duplicate: true }, 200);
      }
      const number = await createIssue(env, payload, fp, fetch);
      return json({ ok: true, issue: number, duplicate: false }, 201);
    } catch (e) {
      console.error("bug-report worker: github error:", e instanceof Error ? e.message : "unknown");
      return json({ ok: false, error: "github api error" }, 502);
    }
  },
};
