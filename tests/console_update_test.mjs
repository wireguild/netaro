import assert from "node:assert/strict";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";

const { releaseStep, sameVersion } = await import(process.env.NETARO_TEST_ROOT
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
