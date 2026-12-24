import assert from "node:assert/strict";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";

globalThis.localStorage = { getItem: key => key === "awgr.lang" ? "ru" : null };
globalThis.document = { querySelector: () => null };
const { ApiError, request, bytes, uuidV7 } = await import(process.env.NETARO_TEST_ROOT
  ? pathToFileURL(resolve(process.env.NETARO_TEST_ROOT, "frontend/src/api.ts"))
  : new URL("../frontend/src/api.ts", import.meta.url));

function operationResponses(statuses) {
  const reads = [];
  globalThis.window = {
    location: { origin: "https://panel.example" },
    setTimeout: queueMicrotask,
    netaroSession: {
      operationScope: async () => "local",
      async request(path) {
        reads.push(path);
        if (reads.length === 1) {
          return Response.json({ state: "queued" }, {
            status: 202,
            headers: { Location: "/api/v1/operations/fixture" },
          });
        }
        assert.ok(statuses.length > 0, "unexpected operation poll");
        return Response.json(statuses.shift());
      },
    },
  };
  return reads;
}

test("routing changes continue polling while the panel recovers a saved revision", async () => {
  const reads = operationResponses([
    { state: "unknown", recovering: true, code: "operation.interrupted" },
    { state: "succeeded", operationId: "fixture", result: { applied: true } },
  ]);
  const result = await request("routing/policy/configuration", "", {
    method: "PATCH",
    data: {},
  });
  assert.equal(result.applied, true);
  assert.equal(result.operationId, "fixture");
  assert.deepEqual(reads, [
    "/api/v1/routing/policy/configuration",
    "/api/v1/operations/fixture",
    "/api/v1/operations/fixture",
  ]);
});

test("a terminal unknown operation still stops polling", async () => {
  const reads = operationResponses([{ state: "unknown", code: "operation.interrupted" }]);
  await assert.rejects(request("routing/policy/configuration", "", {
    method: "PATCH",
    data: {},
  }), error => error instanceof ApiError && error.code === "operation.interrupted");
  assert.equal(reads.length, 2);
});

test("counter formatting keeps byte and scaled precision independent", () => {
  assert.equal(bytes(undefined), "—");
  assert.equal(bytes(0, "/s"), "0 B/s");
  assert.equal(bytes(1536, "/s"), "1,5 KiB/s");
  assert.equal(bytes(12.6), "13 B");
  assert.equal(bytes(1024 ** 2), "1 MiB");
  assert.equal(bytes(1.25 * 1024 ** 3), "1,3 GiB");
});

test("cancelling the wait for an accepted operation prevents the next poll", async () => {
  const reads = operationResponses([{ state: "succeeded" }]);
  const controller = new AbortController();
  window.setTimeout = callback => {
    queueMicrotask(() => controller.abort());
    return setTimeout(callback, 10);
  };
  window.clearTimeout = clearTimeout;
  await assert.rejects(request("routing/policy/configuration", "", {
    method: "PATCH",
    data: {},
    signal: controller.signal,
  }), { name: "AbortError" });
  assert.equal(reads.length, 1);
});

test("cancelling an active operation poll reaches its transport", async () => {
  const reads = operationResponses([]);
  const controller = new AbortController();
  const send = window.netaroSession.request;
  window.netaroSession.request = async (path, init) => {
    if (!reads.length) return send(path);
    controller.abort();
    init.signal.throwIfAborted();
    return Response.json({ state: "succeeded" });
  };
  await assert.rejects(request("routing/policy/configuration", "", {
    method: "PATCH",
    data: {},
    signal: controller.signal,
  }), { name: "AbortError" });
});

test("request IDs use UUIDv7 with a millisecond timestamp", () => {
  const before = Date.now()
  const id = uuidV7()
  assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
  const ms = parseInt(id.slice(0, 13).replace("-", ""), 16)
  assert.ok(ms >= before && ms <= Date.now())
  assert.notEqual(uuidV7(), id)
})
