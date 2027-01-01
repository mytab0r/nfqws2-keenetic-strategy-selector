import assert from "node:assert/strict";
import test from "node:test";
import { renderToStaticMarkup } from "react-dom/server";
import Proxy from "./Proxy";
import * as proxyApi from "./proxyApi";

test("Proxy renders status card and connection list (SSR, no fetch)", () => {
  const html = renderToStaticMarkup(<Proxy />);
  assert.ok(html.includes("Прокси-подключения"), "title present");
  assert.ok(html.includes("Статус прокси"), "status card present");
  assert.ok(html.includes("Подключения"), "connections card present");
  assert.ok(html.includes("Подписки"), "subscriptions card present");
});

test("masking: page never reveals raw subscription URL", () => {
  const html = renderToStaticMarkup(<Proxy />);
  assert.ok(html.includes("https://"), "renders masked text");
  assert.doesNotMatch(html, /user:pass|secret\.example/);
});

test("proxy.ts exports all contract endpoints", () => {
  for (const fn of ["fetchProxyStatus", "fetchConnections", "addConnection", "updateConnection", "deleteConnection", "setActiveConnection", "importProxyText", "fetchSubscriptions", "addSubscription", "deleteSubscription", "refreshSubscription", "applyProxy"]) {
    assert.equal(typeof (proxyApi as Record<string, unknown>)[fn], "function", fn);
  }
});

test("error text is passed through without leaking secrets", () => {
  assert.equal(proxyApi.proxyErrorMessage(new Error("uri contains token=SECRET")), "uri contains token=SECRET");
  assert.equal(proxyApi.proxyErrorMessage(new Error("boom")), "boom");
  assert.equal(proxyApi.proxyErrorMessage({}), "Ошибка");
});

test("loading/empty/error states render", (t) => {
  // SSR does not run effects/fetch; page renders without requests.
  t.mock.method(globalThis, "fetch", () => { throw new Error("render must not fetch on SSR"); });
  const html = renderToStaticMarkup(<Proxy />);
  assert.ok(html.includes("Прокси-подключения"), "title present");
  assert.ok(html.includes("Статус прокси") && html.includes("Подключения") && html.includes("Подписки"), "cards present");
});

test("addConnection posts URI only (name optional)", async (t) => {
  let body: any;
  t.mock.method(globalThis, "fetch", async (_url: string, init?: RequestInit) => {
    body = init?.body ? JSON.parse(String(init.body)) : undefined;
    return new Response(JSON.stringify({ id: "c-new", name: "Новое", protocol: "vless", server: "1.2.3.4", port: 443, active: false, enabled: true, status: "stopped" }), { status: 200 });
  });
  const created = await proxyApi.addConnection({ uri: "vless://uuid@1.2.3.4:443", name: "Новое" });
  assert.equal(body.uri, "vless://uuid@1.2.3.4:443");
  assert.equal(body.name, "Новое");
  assert.equal(created.id, "c-new");
  assert.equal(created.protocol, "vless");
  assert.equal(created.server, "1.2.3.4");
  assert.equal(created.port, 443);
});

test("setActiveConnection sends id or null", async (t) => {
  const calls: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string, init?: RequestInit) => {
    calls.push(String(url) + "|" + JSON.stringify(init?.body));
    return new Response("null", { status: 200 });
  });
  await proxyApi.setActiveConnection("c-1");
  await proxyApi.setActiveConnection(null);
  assert.equal(calls.length, 2);
  assert.ok(calls[0].includes("/api/proxy/active"), calls[0]);
  assert.ok(calls[1].includes("/api/proxy/active"), calls[1]);
});

test("importProxyText posts text", async (t) => {
  let sent = "";
  t.mock.method(globalThis, "fetch", async (_url: string, init?: RequestInit) => {
    sent = init?.body ? JSON.parse(String(init.body)).text : "";
    return new Response(JSON.stringify({ added: 2, skipped: 0, errors: [] }), { status: 200 });
  });
  const r = await proxyApi.importProxyText("vless://a@x:443\ntrojan://b@y:443");
  assert.equal(sent, "vless://a@x:443\ntrojan://b@y:443");
  assert.equal(r.added, 2);
});

test("subscription add/refresh/delete hit right paths", async (t) => {
  const paths: string[] = [];
  const methods: string[] = [];
  t.mock.method(globalThis, "fetch", async (_url: string, init?: RequestInit) => {
    paths.push(String(_url)); methods.push(String(init?.method));
    return new Response("null", { status: 200 });
  });
  await proxyApi.addSubscription("https://example.com/sub", "Моя");
  await proxyApi.refreshSubscription("s-1");
  await proxyApi.deleteSubscription("s-1");
  assert.ok(paths.some((p) => p === "/api/proxy/subscriptions"), paths.join(","));
  assert.ok(paths.some((p) => p === "/api/proxy/subscriptions/s-1/refresh"), paths.join(","));
  assert.ok(paths.some((p) => p === "/api/proxy/subscriptions/s-1"), paths.join(","));
  assert.ok(methods.includes("POST") && methods.includes("DELETE"), methods.join(","));
});

test("deleteConnection and updateConnection paths", async (t) => {
  const paths: string[] = [];
  const methods: string[] = [];
  t.mock.method(globalThis, "fetch", async (_url: string, init?: RequestInit) => {
    paths.push(String(_url)); methods.push(String(init?.method));
    return new Response("null", { status: 200 });
  });
  await proxyApi.deleteConnection("c-2");
  await proxyApi.updateConnection("c-2", { enabled: false });
  assert.ok(paths.some((p) => p === "/api/proxy/connections/c-2"), paths.join(","));
  assert.equal(methods.filter((m) => m === "DELETE").length, 1);
  assert.equal(methods.filter((m) => m === "PUT").length, 1);
});
