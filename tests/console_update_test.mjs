import assert from "node:assert/strict";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";

const { newerStable, releaseStep, sameVersion, stagedOrder } = await import(process.env.NETARO_TEST_ROOT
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
  assert.equal(newerStable("v1.9", "1.10"), true);
  assert.equal(newerStable("1.11", "v1.10"), false);
  assert.equal(newerStable("1.2", "v1.2.0"), false);
  assert.equal(newerStable("unknown", "main"), false);
});
