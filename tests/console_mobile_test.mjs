import assert from "node:assert/strict";
import { test } from "node:test";

globalThis.window = {};
const { isPanelPath } = await import("../frontend/src/mobile.ts");

test("Telegram admin navigation accepts root, cluster and nested standalone panel paths", () => {
  for (const path of ["/", "/node_1-x/", "/ops/netaro/"]) {
    assert.equal(isPanelPath(path), true, path);
  }
});

test("Telegram admin navigation requires a local panel directory", () => {
  for (const path of [undefined, "", "panel/", "/panel", "//example.org/", "/ops//panel/", "/../", "/ops/?q=/"]) {
    assert.equal(isPanelPath(path), false, String(path));
  }
});
