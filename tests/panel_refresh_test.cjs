"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");
const { createContext, runInContext } = require("node:vm");
const { test } = require("node:test");

const root = process.env.NETARO_TEST_ROOT || resolve(__dirname, "..");
const viewStreamSource = readFileSync(resolve(root, "internal/web/ui/static/js/view-stream.js"), "utf8");
const browserSessionSource = readFileSync(resolve(root, "internal/web/ui/static/js/browser-session.js"), "utf8");
test("view stream consumes split CRLF and UTF-8 bytes and discards an unfinished event", async () => {
  const context = createContext({ ReadableStream, TextEncoder, TextDecoder, AbortController });
  const evaluate = code => runInContext(code, context);
  evaluate(viewStreamSource);
  const frames = await evaluate(`(async () => {
    const bytes = new TextEncoder().encode("\\uFEFF: comment\\r\\nevent: state\\r\\ndata: {\\r\\ndata: \\"tag\\":\\"Выходы\\"}\\r\\n\\r\\nevent: state\\ndata: {}\\n");
    const body = new ReadableStream({
      start(controller) {
        for (const byte of bytes) controller.enqueue(Uint8Array.of(byte));
        controller.close();
      },
    });
    const frames = [];
    await readViewStream(body, new AbortController().signal, frame => frames.push(frame.tag));
    return JSON.stringify(frames);
  })()`);
  assert.equal(frames, '["Выходы"]');
});

test("view stream interprets bare fields as empty and retains event IDs until reset", async () => {
  const context = createContext({ ReadableStream, TextEncoder, TextDecoder, AbortController });
  runInContext(viewStreamSource, context);
  const frames = await runInContext(`(async () => {
    const body = new ReadableStream({
      start(controller) {
        const frames = [
          'id: first\\nevent: state\\ndata: {"tag":"first"}\\n\\n',
          'event: state\\ndata: {"tag":"inherited"}\\n\\n',
          'id\\nevent: state\\ndata: {"tag":"reset"}\\n\\n',
          'id: next\\nevent: state\\nevent\\ndata\\ndata: {"tag":"default-type"}\\n\\n',
        ];
        for (const frame of frames) controller.enqueue(new TextEncoder().encode(frame));
        controller.close();
      },
    });
    const received = [];
    await readViewStream(body, new AbortController().signal,
      (frame, event, id) => received.push([frame.tag, event, id]),
      { events: ["state", "message"] });
    return JSON.stringify(received);
  })()`, context);
  assert.deepEqual(JSON.parse(frames), [
    ["first", "state", "first"],
    ["inherited", "state", "first"],
    ["reset", "state", ""],
    ["default-type", "message", "next"],
  ]);
});

test("fallback keeps reading through a stalled SSE reconnect and ignores a late GET after takeover", async () => {
  const timers = new Map(), pending = [], opened = [], values = [];
  let nextTimer = 0;
  let pushFrame;
  const context = createContext({
    AbortController, ReadableStream, TextDecoder, Headers, queueMicrotask,
    setTimeout: (callback, delay) => { timers.set(++nextTimer, { callback, delay }); return nextTimer; },
    clearTimeout: id => timers.delete(id),
    load: signal => new Promise(resolve => pending.push({ signal, resolve })),
    request: (_, { signal }) => new Promise(resolve => opened.push({ signal, resolve })),
    receive: value => values.push(value.tag),
  });
  const flush = () => new Promise(setImmediate);
  const fire = delay => {
    const [id, timer] = [...timers.entries()].find(([, timer]) => delay(timer.delay));
    timers.delete(id);
    return timer.callback();
  };
  runInContext(viewStreamSource + '\nconst subscription = watchJSONResource("/stream", { load, request, receive });', context);
  await flush();
  opened[0].resolve({ ok: false, status: 503 });
  pending[0].resolve({ tag: "fallback-first" });
  await flush();
  void fire(delay => delay < 2_000);
  await flush();
  assert.equal(opened.length, 2, "SSE retries while fallback is active");
  void fire(delay => delay === 3_000);
  pending[1].resolve({ tag: "fallback-during-handshake" });
  await flush();
  void fire(delay => delay === 3_000);
  assert.equal(pending.length, 3);

  opened[1].resolve({
    ok: true, status: 200, headers: new Headers({ "Content-Type": "text/event-stream; charset=utf-8" }),
    body: new ReadableStream({ start(controller) { pushFrame = controller; } }),
  });
  const bytes = frame => new TextEncoder().encode("event: state\ndata: " + JSON.stringify(frame) + "\n\n");
  pushFrame.enqueue(bytes({ same: true, tag: "ignored" }));
  await flush();
  assert.equal(pending[2].signal.aborted, false, "a partial first frame may not take over");
  pushFrame.enqueue(bytes({ tag: "stream-full" }));
  await flush();
  assert.equal(pending[2].signal.aborted, true);
  pending[2].resolve({ tag: "outdated-get" });
  await flush();
  assert.deepEqual(values, ["fallback-first", "fallback-during-handshake", "stream-full"]);
  runInContext("subscription.close()", context);
});

test("the resource watcher times out a stalled fallback GET and tries again", async () => {
  const timers = new Map(), pending = [], errors = [];
  let nextTimer = 0;
  const context = createContext({
    AbortController, queueMicrotask,
    setTimeout: (callback, delay) => { timers.set(++nextTimer, { callback, delay }); return nextTimer; },
    clearTimeout: id => timers.delete(id),
    load: signal => new Promise((resolve, reject) => {
      pending.push(signal);
      signal.addEventListener("abort", () => reject(new Error("aborted")));
    }),
    request: async () => ({ status: 204, ok: true }),
    receive() {},
    onError: error => errors.push(error.message),
  });
  const flush = () => new Promise(setImmediate);
  runInContext(viewStreamSource + ';const subscription = watchJSONResource("/stream", { load, request, receive, onError });', context);
  await flush();
  [...timers.values()].find(timer => timer.delay === 10_000).callback();
  await flush();
  assert.equal(pending[0].aborted, true);
  assert.deepEqual(errors, ["aborted"]);
  void [...timers.values()].find(timer => timer.delay === 3_000).callback();
  assert.equal(pending.length, 2);
  runInContext("subscription.close()", context);
  await flush();
});

test("the workspace map schedules only one retry when its initial GET times out", async () => {
  const timers = new Map(), errors = [];
  let nextTimer = 0;
  const context = createContext({
    AbortController, queueMicrotask, document: { hidden: false },
    setTimeout: (callback, delay) => { timers.set(++nextTimer, { callback, delay }); return nextTimer; },
    clearTimeout: id => timers.delete(id),
    request: (_, { signal }) => new Promise((_, reject) => {
      signal.addEventListener("abort", () => reject(signal.reason), { once: true });
    }),
    render() { assert.fail("a timed-out GET must not render a map"); },
    onError: error => errors.push(error?.name),
  });
  runInContext(viewStreamSource + '\nconst map = watchWorkspaceMap("/map", { request, render, onError });', context);
  const opened = runInContext("map.open()", context);
  [...timers.values()].find(timer => timer.delay === 10_000).callback();
  await opened;
  assert.deepEqual(errors, ["AbortError"]);
  assert.deepEqual([...timers.values()].map(timer => timer.delay), [3_000]);
  runInContext("map.pause()", context);
  assert.equal(timers.size, 0, "pausing must cancel the scheduled retry");
});

test("a signed GET can be aborted after headers without AbortSignal.any", async () => {
  let transportSignal;
  const context = createContext({
    AbortController, AbortSignal: {}, ReadableStream, Response, setTimeout, clearTimeout,
    fetch: async (_, { signal }) => {
      transportSignal = signal;
      return new Response(new ReadableStream({ start(controller) {
        signal.addEventListener("abort", () => controller.error(signal.reason), { once: true });
      } }), { headers: { "Content-Type": "application/json" } });
    },
  });
  const source = browserSessionSource.replace("return { ready, checkSession, request,", "send = fetch; return { ready, checkSession, request,");
  runInContext(source + '\nconst caller = new AbortController();', context);
  const response = await runInContext('browserSession.request("/updates", { signal: caller.signal })', context);
  assert.equal(response.headers.get("Content-Type"), "application/json");
  const data = response.json();
  runInContext("caller.abort()", context);
  assert.equal(transportSignal.aborted, true);
  await assert.rejects(data, { name: "AbortError" });
});
