import assert from "node:assert/strict";
import test from "node:test";
import { routingDefaultTunnelID, ruleConnectionPatch } from "./RulesTable";

const tunnels = [
  { id: "warp", enabled: true, connected: true },
  { id: "germany", enabled: true, connected: true },
];

test("a new rule targets the selected connection even when WARP is first in the list", () => {
  assert.equal(routingDefaultTunnelID(tunnels, "germany"), "germany");
});

test("selecting an offline profile does not silently route its new rule through another VPN", () => {
  const profiles = [{ ...tunnels[0] }, { id: "germany", enabled: false, connected: false }];
  assert.equal(routingDefaultTunnelID(profiles, "germany"), "germany");
});

test("a missing or unfinished selected profile falls back to an available routing connection", () => {
  const profiles = [
    { id: "offline", enabled: false, connected: false },
    { id: "germany", enabled: true, connected: true },
    { id: "standby", enabled: true, connected: false },
  ];
  assert.equal(routingDefaultTunnelID(profiles, "unfinished"), "germany");
  assert.equal(routingDefaultTunnelID(profiles.map((s) => ({ ...s, connected: false })), "unfinished"), "germany");
});

test("a proxy rule is saved as target proxy without a tunnel binding and is never waiting", () => {
  const proxy = { name: "proxy-rule", route: "proxy" as const, tunnel_id: "", waiting_for_connection: true, fallback_tunnel_ids: ["backup"], domains: ["example.com"], ips: [], enabled: true };
  const patch = ruleConnectionPatch(proxy, new Set());
  assert.equal(patch.route, "proxy");
  assert.equal(patch.waiting_for_connection, false);
  assert.deepEqual(patch.fallback_tunnel_ids, []);
  assert.equal(patch.tunnel_id, "");
  const tunnel = ruleConnectionPatch({ ...proxy, route: "tunnel", tunnel_id: "t1", waiting_for_connection: false, fallback_tunnel_ids: ["backup"] }, new Set(["t1", "backup"]));
  assert.equal(tunnel.route, "tunnel");
  assert.equal(tunnel.waiting_for_connection, false);
  assert.deepEqual(tunnel.fallback_tunnel_ids, ["backup"]);
});
