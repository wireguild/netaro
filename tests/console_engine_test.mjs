import assert from "node:assert/strict";
import { test } from "node:test";
import { installationStatus } from "../frontend/src/engine-status.ts";

const old = { state: "done", started: 100, log: ["previous log"], reboot: true };
const queued = { state: "queued", operationId: "new", startedAt: "1970-01-01T00:03:20Z" };

test("a new installation hides the previous result, reboot request and log", () => {
  for (const previous of [undefined, 100]) {
    const status = installationStatus(old, queued, previous);
    assert.equal(status.state, "queued");
    assert.equal(status.started, queued.startedAt);
    assert.equal(status.reboot, false);
    assert.deepEqual(status.log, []);
  }
});

test("a gateway installation can run without a journal entry", () => {
  assert.equal(installationStatus({ state: "idle" }).state, "idle");
  const status = installationStatus({ state: "running", started: 200, log: ["compiling"] });
  assert.equal(status.state, "running");
  assert.deepEqual(status.log, ["compiling"]);
  assert.equal(status.operationId, undefined);
});

test("a matching gateway result replaces an outdated running receipt", () => {
  const operation = { ...queued, state: "running" };
  const status = installationStatus({ ...old, started: 201, operationId: "new" }, operation, 100);
  assert.equal(status.state, "done");
  assert.equal(status.reboot, true);
  assert.equal(status.operationId, "new");
});

test("cluster receipts can identify a job under a different id", () => {
  const job = { operationId: "node", state: "failed", started: 201, log: ["build failed"] };
  const status = installationStatus(job, { ...queued, panelOperationId: "node", state: "running" }, 100);
  assert.equal(status.state, "failed");
  assert.equal(status.operationId, "new");
  assert.deepEqual(status.log, ["build failed"]);
});

test("a later standalone job supersedes the last successful operation", () => {
  const operation = { ...queued, state: "succeeded", finishedAt: "1970-01-01T00:03:30Z" };
  const status = installationStatus({ state: "failed", started: 300, log: ["new error"] }, operation);
  assert.equal(status.state, "failed");
  assert.equal(status.operationId, undefined);
  assert.deepEqual(status.log, ["new error"]);
});

test("recovery, failure before launch and reboot without a log stay visible", () => {
  assert.equal(installationStatus({}, { state: "unknown", recovering: true }).state, "running");
  assert.equal(installationStatus(old, { ...queued, state: "failed" }, 100).state, "failed");
  const status = installationStatus({}, { state: "succeeded", result: { reboot: true } });
  assert.equal(status.state, "done");
  assert.equal(status.reboot, true);
});

test("a previous gateway log cannot leak into a new cluster operation", () => {
  const operation = { ...queued, panelOperationId: "next", state: "running" };
  const status = installationStatus({ ...old, operationId: "previous", started: 210 }, operation);
  assert.equal(status.state, "running");
  assert.deepEqual(status.log, []);
  assert.equal(status.reboot, false);
});
