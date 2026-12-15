import assert from "node:assert/strict";
import { test } from "node:test";
import { gatewayStatus, recentIncidents } from "../frontend/src/overview-status.ts";

test("an informational recovery replaces the failure in the overview", () => {
  const failure = { id: "failure", t: 1, incidentId: "incident", stage: "failure", level: "error" };
  const recovery = { id: "recovery", t: 2, incidentId: "incident", stage: "recovered", level: "info" };
  assert.deepEqual(recentIncidents([failure, recovery]), [recovery]);
  assert.deepEqual(recentIncidents([recovery, failure]), [recovery]);
});

test("independent failures remain visible while completed operations are omitted", () => {
  const failure = { id: "a", t: 1, operationId: "operation", level: "error", stage: "failed" };
  const done = { id: "b", t: 3, operationId: "operation", level: "info", stage: "succeeded" };
  const warning = { id: "c", t: 2, level: "warn" };
  assert.deepEqual(recentIncidents([failure, warning, done]), [warning]);
});

test("a filtered recovered failure cannot become a current overview alert", () => {
  const failure = { id: "old", t: 1, incidentId: "incident", stage: "failure", level: "error", resolvedAt: 2 };
  assert.deepEqual(recentIncidents([failure]), []);
});

test("a cached online gateway cannot appear current while the map is stale", () => {
  assert.equal(gatewayStatus({ online: true, stale: true, runtime: { status: "running" } }), "stale");
  assert.equal(gatewayStatus({ online: true, runtime: { status: "error" } }), "error");
  assert.equal(gatewayStatus({ online: true, runtime: { status: "starting" } }), "starting");
  assert.equal(gatewayStatus({ online: false, runtime: { status: "running" } }), "offline");
  assert.equal(gatewayStatus({ online: true, runtime: { status: "running" } }), "running");
  assert.equal(gatewayStatus({ online: true, runtime: { status: "server_down" } }), "down");
  assert.equal(gatewayStatus({ online: true, runtime: { status: "server_restart" } }), "starting");
});
