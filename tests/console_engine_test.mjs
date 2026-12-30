import assert from "node:assert/strict";
import { test } from "node:test";
import { launchState, moduleProgress, runningEngine, awgEngines, containerEvent, engineImage, installationStatus, lastModuleEvent } from "../frontend/src/engine-status.ts";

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

test("AWG 3.1 kernel support follows its own gateway capability", () => {
  assert.deepEqual(awgEngines([
    { Engine: "awg1.5", Build: "kernel", Features: ["kernel-awg"] },
    { Engine: "awg2.0", Build: "sha256:abc", Features: ["kernel-awg"] },
    { Engine: "awg3.1", Build: "sha256:abc", Features: ["kernel-awg"] },
  ]), [
    { kind: "awg1.5", go: false, kernel: true },
    { kind: "awg2.0", go: true, kernel: true },
    { kind: "awg3.1", go: true, kernel: true },
  ]);
  const legacy = awgEngines([
    { Engine: "awg2.0", Features: ["kernel-awg"] },
    { Engine: "awg3.1", Build: "sha256:abc" },
  ]);
  assert.deepEqual(legacy.at(-1), { kind: "awg3.1", go: true, kernel: false });
});

test("missing and unavailable capabilities cannot be selected", () => {
  const engines = awgEngines([{ Engine: "awg2.0", Unavailable: "missing ip", Features: ["kernel-awg"] }]);
  assert.ok(engines.every(engine => !engine.go && !engine.kernel));
});

test("module summary uses the last timestamped entry, including failures", () => {
  const log = "2026-12-23T16:11:58Z sources\n2026-12-23T16:12:04Z build\n";
  assert.deepEqual(lastModuleEvent(log), { at: "2026-12-23T16:12:04Z", stage: "build" });
  assert.equal(lastModuleEvent(log + "2026-12-23T16:12:05Z failed\n").stage, "failed");
  assert.equal(lastModuleEvent(log + "truncated entry"), undefined);
  assert.equal(lastModuleEvent(), undefined);
});

test("catalog keeps the kernel out of container maintenance and finds shared images", () => {
  const kernel = { Engine: "awg3.1", Build: "kernel", Features: ["kernel-awg"] };
  const go = { Engine: "awg2.0", Build: "sha256:example", Version: "3.1" };
  assert.equal(engineImage([kernel], "awg"), undefined);
  assert.equal(engineImage([kernel, go], "awg"), go);
  for (const [group, Engine] of [["pki", "ikev2"], ["xray", "shadowsocks"], ["egress", "socks5-exit"]]) {
    const cap = { Engine, Build: "sha256:abc" };
    assert.equal(engineImage([cap], group), cap);
    assert.equal(engineImage([cap], "awg"), undefined);
  }
});

test("container status distinguishes installer readiness and actual operations", () => {
  const at = "2026-12-22T18:48:53Z";
  assert.equal(containerEvent("ready"), undefined);
  assert.equal(containerEvent("invalid check all OK"), undefined);
  assert.deepEqual(containerEvent(at + " check all OK"), { at, action:"check", group:"all", result:"OK" });
  assert.equal(containerEvent(at + " rollback xray failed, previous settings retained").result, "failed, previous settings retained");
});

test("only running servers with confirmed generations count towards engine usage", () => {
  const item = { Kind: "awg3.1", Generation: 7 };
  const state = { State: "running", Generation: 7, Applied: 7 };
  assert.equal(runningEngine(item, state), "awg");
  assert.equal(runningEngine({ ...item, KernelAWG: true }, state), "kernel");
  assert.equal(runningEngine({ ...item, Kind: "wireguard" }, state), "wg");
  assert.equal(runningEngine({ ...item, Kind: "awg-exit" }, state), undefined);
  assert.equal(runningEngine({ ...item, Disabled: true }, state), undefined);
  for (const change of [{ Applied: 6 }, { Generation: 8 }, { Problem: "fallback" }, { State: "stopped" }, { Missing: true }]) {
    assert.equal(runningEngine(item, { ...state, ...change }), undefined);
  }
});

test("launch receipt cannot turn an old success into a new installation result", () => {
  const request = { previousJob: "old", previousStatus: "old success", seen: 100 };
  const done = { ID: "new", Result: "done" };
  assert.equal(launchState({ ID: "old", Result: "done" }, "old success", 101, request), "queued");
  assert.equal(launchState({ ID: "new", Result: "pending" }, "old success", 102), "queued");
  assert.equal(launchState(done, "old success", 103, request), "starting");
  assert.equal(launchState(done, "old success", 210, request), "unconfirmed");
  assert.equal(launchState(done, "new stage", 104, request), undefined);
  assert.equal(launchState({ ID: "new", Result: "failed" }, "old success", 105, request), "failed");
});

test("module steps distinguish delayed reports, failure, reboot and completion", () => {
  const at = "2026-12-24T05:10:00Z";
  const seen = Date.parse(at) / 1000;
  const log = at + " dependencies\n" + at + " build\n";
  assert.equal(moduleProgress(log, seen).busy, true);
  assert.equal(moduleProgress(log, seen + 901).delayed, true);
  for (const stage of ["failed", "ready", "reboot"]) {
    const progress = moduleProgress(log + at + " " + stage, seen + 901);
    assert.equal(progress.busy, false);
    assert.equal(progress.delayed, false);
    assert.equal(progress.events.at(-2).stage, "build");
  }
});

test("a previous boot's installation cannot keep requesting a reboot", () => {
  const at = "2026-12-24T05:10:00Z";
  const seen = Date.parse(at) / 1000 + 300;
  assert.equal(moduleProgress(at + " reboot", seen, 3600).last.stage, "reboot");
  assert.equal(moduleProgress(at + " reboot", seen, 60), undefined);
});

test("impossible calendar dates cannot mark an engine update as running", () => {
  assert.equal(containerEvent("2026-02-29T12:00:00Z update all running"), undefined);
  assert.equal(lastModuleEvent("2026-04-31T12:00:00Z build"), undefined);
});
