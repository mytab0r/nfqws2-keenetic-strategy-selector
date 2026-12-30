import assert from "node:assert/strict";
import test from "node:test";
import { engineStatusLine } from "./engineStatus";

test("engineStatusLine shows chosen engine and reason", () => {
  assert.equal(engineStatusLine({ engine: "rust-userspace", reason: "nt_amneziawg не загружен" }), "rust-userspace: nt_amneziawg не загружен");
  assert.equal(engineStatusLine({ engine: "none", reason: "" }), "none");
  assert.equal(engineStatusLine({}), "");
});
