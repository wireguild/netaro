import assert from "node:assert/strict";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";

const { isUpdatePlan, releaseLabel, newerRelease, releaseStep, sameVersion, stagedOrder } = await import(process.env.NETARO_TEST_ROOT
  ? pathToFileURL(resolve(process.env.NETARO_TEST_ROOT, "frontend/src/update-version.ts"))
  : new URL("../frontend/src/update-version.ts", import.meta.url));

test("staged updates recognize a tagged installation without reinstalling", () => {
  assert.equal(sameVersion("v0.1.3", "0.1.3"), true);
  assert.equal(releaseStep("v0.1.3", "0.1.3", false), "installed");
  assert.equal(releaseStep("v0.1.2", "0.1.3", true), "install");
  assert.equal(releaseStep("v0.1.4", "0.1.3", false), "stop");
  assert.equal(sameVersion("v0.1.3-rc1", "0.1.3"), false);
  assert.equal(sameVersion("", ""), false);
});

test("staged updates require an explicit pilot and preserve the confirmed plan", () => {
  const ids = ["east", "west", "north"];
  assert.equal(stagedOrder(ids, ""), null);
  assert.equal(stagedOrder(ids, "removed"), null);
  assert.equal(stagedOrder(["east"], "east"), null);
  const plan = stagedOrder(ids, "west");
  assert.deepEqual(plan, ["west", "east", "north"]);
  assert.deepEqual(stagedOrder(["north", "new", "east", "west"], "", plan), plan);
  assert.equal(stagedOrder(["west", "north"], "", plan), null);
  assert.equal(stagedOrder(ids, "", ["east", "east"]), null);
});

test("agent downloads exclude equal versions and downgrades", () => {
  assert.equal(newerRelease("v1.9", "1.10"), true);
  assert.equal(newerRelease("1.11", "v1.10"), false);
  assert.equal(newerRelease("1.2", "v1.2.0"), false);
  assert.equal(newerRelease("unknown", "main"), false);
  assert.equal(newerRelease("git-" + "a".repeat(64), "v1.0.0"), true);
  assert.equal(newerRelease("git-" + "a".repeat(63), "v1.0.0"), false);
});

test("stable updates respect the installed prerelease version", () => {
  assert.equal(newerRelease("v1.0.0-rc.3", "v0.3.0"), false);
  assert.equal(newerRelease("v1.0.0-rc.3", "v1.0.0-rc.4"), false);
  assert.equal(newerRelease("v1.0.0-rc.3", "1.0.0"), true);
  assert.equal(newerRelease("1.0.0-rc.3+build", "v1.0.1"), true);
  assert.equal(newerRelease("v1.0.0+build-1", "1.0.0"), false);
  assert.equal(newerRelease("devel", "v0.3.0"), true);
  assert.equal(releaseStep("v1.0.0-rc.3", "v0.3.0", true), "stop");
  assert.equal(releaseStep("v1.0.0-rc.3", "v1.0.0", true), "install");
});

test("SemVer compares numeric prerelease identifiers and ignores build metadata", () => {
  assert.equal(releaseStep("v1.0.0-rc.3", "v1.0.0-rc.4", true, "unstable"), "install");
  assert.equal(releaseStep("v1.0.0-rc.4", "v1.0.0-rc.10", true, "unstable"), "install");
  assert.equal(releaseStep("v1.0.0-rc.10", "v1.0.0-rc.4", true, "unstable"), "stop");
  assert.equal(releaseStep("1.0.0", "v1.0.0-rc.4", true, "unstable"), "stop");
  assert.equal(sameVersion("1.0.0-rc.3+a", "v1.0.0-rc.3+b"), true);
  assert.equal(newerRelease("v1.0.0-rc.01", "v0.3.0"), false);
  assert.equal(newerRelease("v1.0.0", "v2.0.0.1"), false);
  assert.equal(releaseStep("v1.0.0", "v2.0.0.1", true), "stop");
});


test("the configured channel controls previews independently of the installed version", () => {
  for (const current of ["v0.3.0", "v1.0.0-rc.3"]) {
    assert.equal(newerRelease(current, "v1.0.0-rc.4", "stable"), false);
    assert.equal(newerRelease(current, "v1.0.0-rc.4", "unstable"), true);
    assert.equal(releaseStep(current, "v1.0.0-rc.4", true, "stable"), "stop");
    assert.equal(releaseStep(current, "v1.0.0-rc.4", true, "unstable"), "install");
  }
  for (const channel of ["stable", "unstable"]) {
    assert.equal(newerRelease("v1.0.0-rc.3", "v0.3.0", channel), false);
    assert.equal(newerRelease("v1.0.0-rc.3", "v1.0.0", channel), true);
  }
});

test("badges distinguish GitHub Latest, previews and other releases", () => {
  assert.equal(releaseLabel("v1.0.0-rc.4", "v0.3.0"), "Pre-release");
  assert.equal(releaseLabel("v1.0.0", "v0.3.0", true), "Pre-release");
  assert.equal(releaseLabel("0.3.0", "v0.3.0"), "Latest");
  assert.equal(releaseLabel("v1.0.0", "v0.3.0"), "");
  assert.equal(releaseLabel("v0.3.0"), "");
});

test("stored plans require an ordered prefix of valid receipts and distinct gateways", () => {
  const receipt = { node: "east", key: "key", scope: "scope" };
  const plan = {
    created: 12345, release: "demo", version: "1.0", nodes: ["east", "west"],
    steps: [receipt, { node: "west", installed: true }],
  };
  assert.ok(isUpdatePlan(plan));
  assert.ok(isUpdatePlan({ ...plan, steps: [{ ...receipt, id: "" }] }));
  for (const patch of [
    { nodes: ["east", "east"] }, { nodes: ["east", ".."] },
    { nodes: ["east", {}] }, { created: "bad" }, { version: null },
    { steps: [null] }, { steps: [{ ...receipt, scope: {} }] },
    { steps: [{ ...receipt, id: 1 }] }, { steps: plan.steps.toReversed() },
  ]) assert.equal(isUpdatePlan({ ...plan, ...patch }), false);
});

test("branch builds recognize the commit returned by the update check", () => {
  for (const length of [40, 64]) {
    const sha = "a".repeat(length);
    assert.equal(releaseStep("git-" + sha, sha, true, "unstable"), "installed");
    assert.equal(releaseStep("git-" + sha, "b".repeat(length), true, "unstable"), "install");
    assert.equal(sameVersion("git-" + sha + "+dirty", sha), false);
  }
});

test("rollout decisions retain numeric precision for valid Go release tags", () => {
  for (const prefix of ["v1.0.", "v1.0.0-rc."]) {
    const current = prefix + "9007199254740992";
    const next = prefix + "9007199254740993";
    assert.equal(sameVersion(current, next), false);
    assert.equal(newerRelease(current, next, "unstable"), true);
    assert.equal(releaseStep(next, current, true, "unstable"), "stop");
    assert.equal(sameVersion(current, current.slice(1)), true);
  }
  assert.equal(newerRelease("1.0.0-9007199254740993.a", "1.0.0-9007199254740992.b", "unstable"), false);
  assert.equal(newerRelease("1.0.0", "1.0.09007199254740993"), false);
});
