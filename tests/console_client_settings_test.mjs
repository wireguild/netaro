import assert from "node:assert/strict";
import { test } from "node:test";
import { clientSettingsPatch } from "../frontend/src/client-settings.ts";

test("unrelated edits preserve automatic client suspension", () => {
  const values = { enabled: false, note: "edited", expires: "" };
  const patch = clientSettingsPatch(values, "", false);
  assert.equal(patch.policy.note, "edited");
  assert.equal(Object.hasOwn(patch, "enabled"), false);
  assert.equal(clientSettingsPatch(values, "", true).enabled, false);
  assert.equal(clientSettingsPatch({ ...values, enabled: true }, "", false).enabled, true);
});
