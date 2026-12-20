import assert from "node:assert/strict";
import test from "node:test";
import type { AwgRoutingState } from "@/types/api";
import { routingStateMessage } from "./routingStateMessage";

const state = (over: Partial<AwgRoutingState> = {}): AwgRoutingState =>
  ({ revision: 0, applying: false, ready: true, ...over });

test("applying wins over any other state", () => {
  const view = routingStateMessage(state({ applying: true, warning: "пропущены зоны", error: "x", revision: 3 }), 0);
  assert.equal(view?.kind, "applying");
  assert.equal(view?.role, "status");
  assert.match(view!.text, /Настройки применяются/);
  assert.equal(view!.showApply, false);
});

test("error renders as an alert with the backend message", () => {
  const view = routingStateMessage(state({ error: "iptables down", revision: 2, ready: false }), 0);
  assert.equal(view?.kind, "error");
  assert.equal(view?.role, "alert");
  assert.match(view!.text, /Не удалось подготовить маршруты: iptables down/);
});

test("warning with !ready shows the warning itself plus a retry action, not a bare phrase", () => {
  const view = routingStateMessage(state({ revision: 2, ready: false, applied_revision: 2, warning: "пропущены зоны с недоступным туннелем: awg1" }), 0);
  assert.equal(view?.kind, "not-ready");
  assert.equal(view!.text, "пропущены зоны с недоступным туннелем: awg1");
  assert.equal(view!.showApply, true);
});

test("unapplied saved revision explains the revision gap and offers apply", () => {
  assert.match(routingStateMessage(state({ revision: 5, applied_revision: 4, ready: false }), 0)!.text, /ревизия маршрутов 5 не применена — на роутере действует 4/);
  const missing = routingStateMessage(state({ revision: 5, ready: false }), 0)!;
  assert.equal(missing.kind, "stale-revision");
  assert.match(missing.text, /действует —/);
  assert.equal(missing.showApply, true);
});

test("not ready without a warning still explains and offers a retry, never a bare phrase", () => {
  const view = routingStateMessage(state({ revision: 3, applied_revision: 3, ready: false }), 0);
  assert.equal(view?.kind, "not-ready");
  assert.match(view!.text, /ревизия 3.*не подтверждены.*повторно/i);
  assert.equal(view!.showApply, true);
});

test("warning with ready state is informational only", () => {
  const view = routingStateMessage(state({ ready: true, warning: "частичная готовность" }), 0);
  assert.equal(view?.kind, "warning");
  assert.equal(view!.text, "частичная готовность");
  assert.equal(view!.showApply, false);
});

test("ready plus a confirmed reconnect shows the reconnect notice without actions", () => {
  const view = routingStateMessage(state({ revision: 7, ready: true }), 7);
  assert.equal(view?.kind, "reconnect");
  assert.match(view!.text, /Маршруты применены.*переподключить/);
  assert.equal(view!.showApply, false);
});

test("quiet states produce no card", () => {
  assert.equal(routingStateMessage(state(), 0), null);
  assert.equal(routingStateMessage(undefined, 0), null);
});