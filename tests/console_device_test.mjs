import assert from "node:assert/strict";
import { test } from "node:test";
import { sessionDevice } from "../frontend/src/session-device.ts";

test("session device uses browser-specific tokens and avoids guessing OS versions", () => {
  for (const [ua, browser, os, kind] of [
    ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/158.0.0.0 Safari/537.36", "Chrome 158", "macOS", "desktop"],
    ["(Windows NT 10.0) Chrome/123.0 Safari/537.36 Edg/123.0", "Edge 123", "Windows", "desktop"],
    ["(Linux; Android 12) Chrome/125.0 Mobile SamsungBrowser/26.0", "Samsung Internet 26", "Android", "phone"],
    ["(iPhone; CPU iPhone OS 17 like Mac OS X) CriOS/125.0 Mobile/1 Safari/604.1", "Chrome 125", "iOS", "phone"],
    ["(iPad; CPU OS 16 like Mac OS X) Version/16.1 Mobile/1 Safari/604.1", "Safari 16.1", "iPadOS", "tablet"],
    ["", "", "", "unknown"],
  ]) assert.deepEqual(sessionDevice(ua), { browser, os, kind });
});
