import assert from "node:assert/strict";
import { test } from "node:test";
import { gatewayUsage, memoryUsage } from "../frontend/src/resource-usage.ts";

test("gateway usage distinguishes zero from unavailable and stale samples", () => {
  const router = { online: true, runtime: { cpu: 0, memory: 37.6 } };
  assert.deepEqual(gatewayUsage(router), { cpu: "0%", memory: "38%" });
  assert.deepEqual(gatewayUsage({ online: true, runtime: { memory: 0 } }), { cpu: "—", memory: "0%" });
  for (const flags of [{ online: false }, { stale: true }]) {
    assert.deepEqual(gatewayUsage({ ...router, ...flags }), { cpu: "—", memory: "—" });
  }
});

test("server memory keeps byte counts and rounds the used fraction", () => {
  assert.deepEqual(memoryUsage([3, 8]), { used: 3, total: 8, percent: "38%" });
  assert.equal(memoryUsage([0, 8]).percent, "0%");
  for (const sample of [undefined, [0, 0], [1], [9, 8], [NaN, 8]]) {
    assert.equal(memoryUsage(sample), undefined);
  }
});
