import assert from "node:assert/strict";

// Run in the browser test's isolated DRY_RUN tab. Keep the real stream and
// pagination logic, but supply a repeatable catalog without writing clients.
export async function benchmarkMap({ send, evaluate, wait, click }, count) {
  assert.ok(Number.isInteger(count) && count >= 13 && count <= 10000);
  await send("Performance.enable");
  const metrics = async () => {
    const { metrics } = await send("Performance.getMetrics");
    return Object.fromEntries(metrics.map(({ name, value }) => [name, value]));
  };
  await evaluate(n => {
    const watch = window.netaroWatchMap;
    window.netaroWatchMap = (path, options) => watch(path, {
      ...options,
      render(data) {
        const [router, ...others] = data.routers;
        if (!router?.shape) return options.render(data);
        return options.render({
          ...data,
          routers: [{ ...router, shape: { ...router.shape, clientCount: n } }, ...others],
        });
      },
    });
    const session = window.netaroSession;
    const request = session.request.bind(session);
    session.request = async (path, ...args) => {
      const url = new URL(path, location.origin);
      if (!url.pathname.endsWith("/clients") || !url.searchParams.has("q")) return request(path, ...args);
      const offset = Number(url.searchParams.get("cursor"));
      const end = Math.min(n, offset + 100);
      const items = Array.from({ length: end - offset }, (_, i) => {
        const id = offset + i;
        return { id: "c" + id, name: "Device " + id, ip: `10.0.${Math.floor(id / 250)}.${id % 250 + 1}`, status: "online" };
      });
      return Response.json({ count: n, items, nextCursor: end < n ? String(end) : "" });
    };
  }, count);
  await click('button[aria-label="Обновить данные"]');
  await wait(n => document.querySelectorAll('[data-map-node="client"]').length === n, count);
  await evaluate(() => document.querySelector('[data-map-node="client"]').focus());
  const frame = () => evaluate(() => new Promise(resolve => requestAnimationFrame(() =>
    requestAnimationFrame(() => resolve(document.activeElement.dataset.index)))));
  const press = async (key, windowsVirtualKeyCode) => {
    for (const type of ["keyDown", "keyUp"]) {
      const text = type === "keyDown" && key === "Enter" ? "\r" : "";
      await send("Input.dispatchKeyEvent", { type, key, code: key, windowsVirtualKeyCode, text });
    }
  };
  assert.equal(await frame(), "0");
  const start = await metrics();
  const times = [];
  for (let i = 1; i <= 12; i++) {
    const t = performance.now();
    await press("ArrowRight", 39);
    assert.equal(await frame(), String(i));
    times.push(Math.round(performance.now() - t));
  }
  const end = await metrics();
  console.log({ count, twoFramesMs: times, scriptMs: 1000 * (end.ScriptDuration - start.ScriptDuration),
    taskMs: 1000 * (end.TaskDuration - start.TaskDuration) });
  await press("End", 35);
  assert.equal(await frame(), String(count - 1));
  await press("Enter", 13);
  await wait(() => document.activeElement.getAttribute("aria-pressed") === "true");
  assert.equal(await evaluate(() => document.querySelectorAll('[data-map-node="client"][tabindex="0"]').length), 1);
  await press("Home", 36);
  assert.equal(await frame(), "0");

  const viewport = await evaluate(() => {
    const lane = document.querySelector('[data-map-node="client"]').parentElement;
    const rect = lane.getBoundingClientRect();
    return {
      x: rect.x + rect.width / 2,
      y: rect.y + rect.height / 2,
      distance: Math.min(1400, lane.scrollHeight - lane.clientHeight),
    };
  });
  if (viewport.distance > 0) {
    await send("Input.dispatchMouseEvent", {
      type: "mouseWheel", x: viewport.x, y: viewport.y, deltaX: 0, deltaY: viewport.distance,
    });
    await wait(distance => {
      const lane = document.querySelector('[data-map-node="client"]').parentElement;
      if (lane.scrollTop < distance / 2) return false;
      const bounds = lane.getBoundingClientRect();
      const visible = [...lane.children].filter(button => {
        const rect = button.getBoundingClientRect();
        return rect.top >= bounds.top && rect.bottom <= bounds.bottom;
      });
      return visible.length > 0 && visible.every(button => button.querySelector("svg"));
    }, viewport.distance);
    assert.equal(await evaluate(() => document.activeElement.dataset.index), "0");
    await evaluate(() => {
      document.querySelector('[data-map-node="client"]').parentElement.scrollTop = 0;
    });
    assert.equal(await frame(), "0");
  }
}
