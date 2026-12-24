import assert from "node:assert/strict";
import { test } from "node:test";
import { validArchivePassword } from "../frontend/src/archive-password.ts";

test("backup password uses Unicode code points and a UTF-8 byte limit", () => {
  assert.equal(validArchivePassword("🍏".repeat(6)), false);
  assert.equal(validArchivePassword("🍏".repeat(12)), true);
  assert.equal(validArchivePassword("я".repeat(512)), true);
  assert.equal(validArchivePassword("я".repeat(513)), false);
});
