import {
  send,
  evaluate,
  wait,
  socket,
  errors,
  responses,
} from "./console_cdp.mjs";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { writeFileSync } from "node:fs";
import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
const [binary, count = "500", profile] = process.argv.slice(2);
assert.ok(
  Number.isInteger(Number(count)) &&
    Number(count) > 0 &&
    Number(count) <= 10000,
);
const server = spawn(binary, [], { stdio: ["pipe", "pipe", "inherit"] });
const origin = String((await once(server.stdout, "data"))[0]).trim();
const save = (name, data) =>
  writeFileSync(profile + "-" + name + ".json", JSON.stringify(data));
function fixture(n, lang) {
  if (location.protocol !== "http:") return;
  localStorage.setItem("awgr.lang", lang);
  const Accounts = Array.from({ length: n }, (_, i) => ({
    User: "user" + i,
    Device: "device" + i,
    Name: "Person " + i,
  }));
  window.fetch = async () =>
    Response.json([
      {
        ID: "a".repeat(64),
        Name: "Test gateway",
        Report: {},
        Summary: {},
        Revision: 1,
        Accounts,
      },
    ]);
  window.lab = { long: [], shifts: [], events: [] };
  const observer = new MutationObserver(() => {
    if (document.querySelector("[data-access-key=user0]")) {
      observer.disconnect();
      requestAnimationFrame(() =>
        requestAnimationFrame(() => performance.mark("ready")),
      );
    }
  });
  observer.observe(document, { subtree: true, childList: true });
  for (const type of [
    "largest-contentful-paint",
    "layout-shift",
    "longtask",
    "event",
  ]) {
    new PerformanceObserver((list) => {
      for (const e of list.getEntries()) {
        if (type === "largest-contentful-paint")
          lab.lcp = [
            e.startTime,
            e.element?.tagName,
            e.element?.innerText?.slice(0, 40),
          ];
        if (type === "layout-shift" && !e.hadRecentInput)
          lab.shifts.push([e.startTime, e.value]);
        if (type === "longtask") lab.long.push(e.duration);
        if (type === "event" && e.interactionId)
          lab.events.push([
            e.name,
            e.duration,
            e.processingStart - e.startTime,
            e.processingEnd - e.processingStart,
          ]);
      }
    }).observe({ type, buffered: true, durationThreshold: 16 });
  }
}
const trace = [];
const requests = new Map();
const network = [];
let finish;
socket.addEventListener("message", ({ data }) => {
  const { method, params } = JSON.parse(data);
  if (
    method === "Network.requestWillBeSent" &&
    params.request.url.startsWith(origin + "/console/")
  )
    requests.set(params.requestId, [
      params.request.url.split("/").pop(),
      params.initiator.type,
      params.request.initialPriority,
    ]);
  if (method === "Network.loadingFinished" && requests.has(params.requestId)) {
    network.push([...requests.get(params.requestId), params.encodedDataLength]);
    requests.delete(params.requestId);
  }
  if (method === "Tracing.dataCollected") trace.push(...params.value);
  if (method === "Tracing.tracingComplete") finish();
  if (method === "Runtime.consoleAPICalled" && params.type === "error")
    errors.push(params.args.map((x) => x.value));
});
async function start() {
  await send("Tracing.start", {
    categories: "devtools.timeline,blink.user_timing,v8,loading",
  });
  await send("Profiler.start");
}
async function stop(name) {
  const cpu = await send("Profiler.stop");
  const done = new Promise((r) => (finish = r));
  await send("Tracing.end");
  await done;
  save(name + "-trace", { traceEvents: trace.splice(0) });
  save(name + "-cpu", cpu.profile);
}
const frames = () =>
  evaluate(
    () =>
      new Promise((r) =>
        requestAnimationFrame(() =>
          requestAnimationFrame(() => r(performance.now())),
        ),
      ),
  );
async function key(key, windowsVirtualKeyCode, modifiers = 0) {
  for (const type of ["keyDown", "keyUp"])
    await send("Input.dispatchKeyEvent", {
      type,
      key,
      windowsVirtualKeyCode,
      modifiers,
    });
}
async function cycle() {
  const t = performance.now();
  await key("k", 75, 2);
  await evaluate(
    () =>
      new Promise((resolve, reject) => {
        const deadline = performance.now() + 16000;
        const check = () =>
          document.activeElement?.matches("[cmdk-input]")
            ? resolve()
            : performance.now() > deadline
              ? reject(new Error("Search input did not receive focus"))
              : requestAnimationFrame(check);
        check();
      }),
  );
  const options = await evaluate(
    () => document.querySelectorAll("[cmdk-item]").length,
  );
  assert.ok(options >= 2 * Number(count));
  await frames();
  const a = performance.now();
  await send("Input.insertText", { text: "user" + (Number(count) - 1) });
  await frames();
  const b = performance.now();
  assert.ok(
    await evaluate(
      (id) => !!document.querySelector('[data-value="user ' + id + '"]'),
      "user" + (Number(count) - 1),
    ),
  );
  await key("Escape", 27);
  await frames();
  assert.ok(await evaluate(() => !document.querySelector("[cmdk-input]")));
  return [a - t, b - a, performance.now() - b];
}
async function memory() {
  await delay(350);
  await send("HeapProfiler.collectGarbage");
  return [
    (await send("Runtime.getHeapUsage")).usedSize,
    await send("Memory.getDOMCounters"),
  ];
}
try {
  for (const domain of ["Page", "Network", "Runtime", "Audits"])
    await send(domain + ".enable");
  await send("Emulation.setDeviceMetricsOverride", {
    width: 1440,
    height: 940,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await send("Page.addScriptToEvaluateOnNewDocument", {
    source:
      "(" +
      fixture +
      ")(" +
      Number(count) +
      "," +
      JSON.stringify(process.env.LANG_TEST || "ru") +
      ")",
  });
  if (process.env.SLOW) {
    await send("Emulation.setCPUThrottlingRate", { rate: 4 });
    await send("Network.emulateNetworkConditions", {
      offline: false,
      latency: 60,
      downloadThroughput: 625000,
      uploadThroughput: 250000,
    });
  }
  if (profile) {
    await send("Profiler.enable");
    await send("Profiler.startPreciseCoverage", {
      callCount: false,
      detailed: true,
    });
    await send("DOM.enable");
    await send("CSS.enable");
    await send("CSS.startRuleUsageTracking");
    await start();
  }
  for (const warm of [false, true]) {
    if (warm) await send("Page.navigate", { url: "about:blank" });
    network.length = 0;
    await send("Page.navigate", { url: origin + "/#/users" });
    await wait(() => !!document.querySelector("[data-access-key=user0]"));
    await frames();
    await delay(260);
    const load = await evaluate(() => ({
      ...lab,
      ready: performance.getEntriesByName("ready")[0]?.startTime,
      paint: performance
        .getEntriesByType("paint")
        .map((e) => [e.name, e.startTime]),
      ttfb: performance.getEntriesByType("navigation")[0].responseStart,
      resources: performance
        .getEntriesByType("resource")
        .map((e) => [
          e.name.split("/").pop(),
          e.transferSize,
          e.encodedBodySize,
          e.decodedBodySize,
          e.startTime,
          e.responseEnd,
        ]),
    }));
    load.network = network.slice();
    if (profile && !warm) {
      await stop("load");
      save("coverage", await send("Profiler.takePreciseCoverage"));
      await send("Profiler.stopPreciseCoverage");
      save("css", await send("CSS.stopRuleUsageTracking"));
      await send("CSS.disable");
      await send("DOM.disable");
    }
    if (profile && warm) await start();
    const times = await cycle();
    if (profile && warm) await stop("search");
    console.log(
      JSON.stringify({
        binary,
        count,
        warm,
        load,
        times,
        events: await evaluate(() => lab.events),
        long: await evaluate(() => lab.long),
        commits: await evaluate(() => window.commits),
      }),
    );
  }
  if (profile) {
    await send("HeapProfiler.startSampling");
    const samples = [await memory()];
    for (let i = 1; i <= 40; i++) {
      await cycle();
      if (i % 5 === 0) samples.push(await memory());
    }
    save("memory", samples);
    save("alloc", (await send("HeapProfiler.stopSampling")).profile);

    // Closing a full list without filtering is the worst case for detached
    // results. Do not focus another field before sampling.
    const unfiltered = [await memory()];
    for (let i = 0; i < 5; i++) {
      await key("k", 75, 2);
      await wait(() => document.activeElement?.matches("[cmdk-input]"));
      await key("Escape", 27);
      await frames();
      assert.ok(await evaluate(() => !document.querySelector("[cmdk-input]")));
      unfiltered.push(await memory());
    }
    save("unfiltered", unfiltered);
    await key("k", 75, 2);
    await wait(() => document.activeElement?.matches("[cmdk-input]"));
    await delay(250);
    save(
      "geometry",
      await evaluate(() =>
        Array.from(document.querySelectorAll("[cmdk-item]"), (el) => [
          el.innerText,
          el.offsetTop,
          el.offsetWidth,
          el.offsetHeight,
        ]),
      ),
    );
    await key("End", 35);
    await frames();
    assert.equal(
      await evaluate(
        () =>
          document.querySelector("[cmdk-item][aria-selected=true]")?.dataset
            .value,
      ),
      "device device" + (Number(count) - 1),
    );
    await key("Home", 36);
    await frames();
    assert.ok(
      await evaluate(
        () => document.querySelector("[cmdk-item]").ariaSelected === "true",
      ),
    );
    await send("Input.insertText", { text: "user" + (Number(count) - 1) });
    await frames();
    await key("Enter", 13);
    await wait(
      (id) =>
        location.hash === "#/users/" + id &&
        document.querySelector('[data-access-key="' + id + '"]')
          ?.ariaCurrent === "true",
      "user" + (Number(count) - 1),
    );
    await evaluate(() => history.back());
    await wait(
      () =>
        location.hash === "#/users" &&
        !!document.querySelector("[data-access-key=user0]"),
    );
    await evaluate(() => history.forward());
    await wait(
      (id) =>
        location.hash === "#/users/" + id &&
        document.querySelector('[data-access-key="' + id + '"]')
          ?.ariaCurrent === "true",
      "user" + (Number(count) - 1),
    );
  }
  assert.deepEqual(errors, []);
  assert.deepEqual(responses, []);
} finally {
  server.stdin.end();
  await send("Page.close");
  socket.close();
}
