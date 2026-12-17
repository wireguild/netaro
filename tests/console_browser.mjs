import assert from "node:assert/strict";
import { createHmac, randomUUID } from "node:crypto";

const address = new URL(process.env.NETARO_CONSOLE_URL || "http://127.0.0.1:15173/");
const debuggerURL = new URL(process.env.NETARO_CHROME_URL || "http://127.0.0.1:19279/");
const password = process.env.NETARO_PANEL_PASSWORD || "netaro-demo";
const cluster = process.env.NETARO_CONSOLE_CLUSTER === "1";
const prefix = "UI " + randomUUID().slice(0, 7);
for (const url of [address, debuggerURL]) {
  assert.ok(["localhost", "127.0.0.1", "[::1]"].includes(url.hostname), "Use only an isolated loopback Netaro instance.");
}

const tab = await fetch(new URL("/json/new?about:blank", debuggerURL), { method: "PUT" }).then(response => response.json());
const socket = new WebSocket(tab.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  socket.addEventListener("open", resolve, { once: true });
  socket.addEventListener("error", reject, { once: true });
});
const commands = new Map();
const responses = [];
const errors = [];
let sequence = 0;
socket.addEventListener("message", ({ data }) => {
  const { id, result, error, method, params } = JSON.parse(data);
  if (id) {
    const command = commands.get(id);
    commands.delete(id);
    if (error) command.reject(error);
    else command.resolve(result);
  }
  if (method === "Network.responseReceived") {
    const response = params.response;
    const url = new URL(response.url);
    if (url.origin === address.origin) responses.push({ path: url.pathname, status: response.status });
  }
  if (method === "Runtime.exceptionThrown") errors.push(params.exceptionDetails.exception?.description || params.exceptionDetails.text);
  if (method === "Audits.issueAdded" && params.issue.code === "ContentSecurityPolicyIssue") errors.push(params.issue.code);
});

function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    commands.set(++sequence, { resolve, reject });
    socket.send(JSON.stringify({ id: sequence, method, params }));
  });
}
async function evaluate(fn, ...args) {
  const result = await send("Runtime.evaluate", {
    expression: `(${fn})(...${JSON.stringify(args)})`, returnByValue: true, awaitPromise: true,
  });
  if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text);
  return result.result.value;
}
async function wait(fn, ...args) {
  const due = Date.now() + 16_000;
  do {
    const value = await evaluate(fn, ...args);
    if (value) return value;
    await new Promise(resolve => setTimeout(resolve, 125));
  } while (Date.now() < due);
  const notices = await evaluate(() => [...document.querySelectorAll('[data-notice],[role="dialog"] [role="alert"]')].map(node => node.textContent));
  throw new Error(`Timed out: ${fn}. Arguments: ${JSON.stringify(args.slice(0, 1))}. Notices: ${JSON.stringify(notices)}. Latest HTTP: ${JSON.stringify(responses.slice(-10))}`);
}

const heading = text => wait(value => document.querySelector("h1")?.textContent === value, text);
const shown = selector => wait(value => Boolean(document.querySelector(value)?.getClientRects().length), selector);
const textIn = (selector, text) => wait((s, value) => document.querySelector(s)?.textContent.includes(value), selector, text);
const button = (text, scope = "body") => wait((value, within) => {
  if (within === "body" && document.querySelector('[role="dialog"]')) return false;
  const target = Array.from(document.querySelectorAll(within + " button"))
    .find(node => node.textContent.trim() === value && node.getClientRects().length && !node.disabled);
  if (!target) return false;
  if (target.getAttribute("aria-haspopup") === "menu") {
    target.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, cancelable: true, button: 0 }));
  } else if (target.getAttribute("role") === "tab") {
    target.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true, button: 0 }));
  } else target.click();
  return true;
}, text, scope);
const click = selector => wait(value => {
  const target = document.querySelector(value);
  if (!target?.getClientRects().length) return false;
  if (target.getAttribute("aria-haspopup") === "menu") {
    target.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, cancelable: true, button: 0 }));
  } else if (target.getAttribute("role") === "tab") {
    target.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true, button: 0 }));
  } else target.click();
  return true;
}, selector);
const accountItem = label => wait(value => {
  const target = [...document.querySelectorAll('[role="menuitem"]')]
    .find(item => item.textContent.trim() === value);
  if (!target) return false;
  target.click();
  return true;
}, label);
const accountMenu = '[aria-label="Администратор, меню"]';
const fill = (selector, value) => wait((query, text) => {
  const field = document.querySelector(query);
  if (!field) return false;
  if (field.matches('[role="combobox"]') && !(field instanceof HTMLInputElement)) {
    if (field.getAttribute("aria-expanded") !== "true") {
      field.click();
      return false;
    }
    const option = [...document.querySelectorAll('[role="option"]')]
      .find(item => item.dataset.value === String(text));
    if (!option) return false;
    option.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    return true;
  }
  const prototype = field instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(prototype, "value").set.call(field, text);
  field.dispatchEvent(new Event("input", { bubbles: true }));
  return true;
}, selector, value);
async function section(route, label) {
  await click(`nav a[href="#/${route}"]`);
  await heading(label);
}
async function checkTabLabels() {
  await shown('main [role="tab"]');
  const clipped = await evaluate(() => [...document.querySelectorAll('main [role="tab"]')]
    .filter(tab => {
      const label = document.createRange();
      label.selectNodeContents(tab);
      const rect = tab.getBoundingClientRect();
      return rect.left < 0 || rect.right > innerWidth || tab.scrollWidth > tab.clientWidth ||
        label.getClientRects().length > 1;
    })
    .map(tab => tab.textContent.trim()));
  assert.deepEqual(clipped, [], "Tab labels should fit on one line inside the viewport");
}
const apiSeen = (path, status = 200) =>
  assert.ok(responses.some(response => response.path.endsWith("/api/v1/" + path) && response.status === status),
    `Expected API response ${status} for ${path}`);

async function expectResourcePolling(...paths) {
  const reads = path => responses.filter(response => response.path.endsWith("/api/v1/" + path) && response.status === 200).length;
  const previous = paths.map(reads);
  const due = Date.now() + 8_000;
  let pending = paths;
  while (pending.length && Date.now() < due) {
    await new Promise(resolve => setTimeout(resolve, 125));
    pending = paths.filter((path, index) => reads(path) <= previous[index]);
  }
  assert.deepEqual(pending, [], "The console refreshes visible data without manual refresh");
}

async function checkDrawerDraft() {
  await button("Добавить клиента");
  const field = '[data-slot="drawer-content"] input[name="name"]';
  await fill(field, prefix);
  // Vaul ignores gestures during the opening animation.
  await new Promise(resolve => setTimeout(resolve, 650));
  const top = await evaluate(() => document.querySelector('[data-slot="drawer-content"]').getBoundingClientRect().top);
  await send("Emulation.setTouchEmulationEnabled", { enabled: true });
  try {
    const touch = (type, offset) => send("Input.dispatchTouchEvent", {
      type, touchPoints: type === "touchEnd" ? [] : [{ x: 190, y: top + 26 + offset }],
    });
    await touch("touchStart", 0);
    for (let step = 1; step <= 10; step++) await touch("touchMove", step * (844 - top) * 0.06);
    await touch("touchEnd", 0);
    await button("Продолжить редактирование", '[role="alertdialog"][data-state="open"]');
    await wait((selector, original, draft) => {
      const input = document.querySelector(selector);
      const drawer = input?.closest('[data-slot="drawer-content"]');
      return document.activeElement === input && input.value === draft &&
        Math.abs(drawer.getBoundingClientRect().top - original) < 2;
    }, field, top, prefix);
    await button("Отмена", '[role="dialog"]');
    await wait(() => !document.querySelector('[role="dialog"]'));
  } finally {
    await send("Emulation.setTouchEmulationEnabled", { enabled: false });
  }
}

async function expectClientCursorRecovery() {
  await evaluate(() => {
    const session = window.netaroSession;
    const request = session.request;
    const fixture = { expired: false, recovered: false, restore: () => { session.request = request; } };
    window.netaroCursorFixture = fixture;
    session.request = async (path, ...args) => {
      const url = new URL(path, location.origin);
      if (!url.pathname.endsWith("/api/v1/clients") || (args[0]?.method ?? "GET") !== "GET") {
        return request(path, ...args);
      }
      const cursor = url.searchParams.get("cursor");
      if (cursor === "expired-test-cursor") {
        fixture.expired = true;
        return Response.json({ code: "err.cursor_expired" }, { status: 409 });
      }
      const recovery = fixture.expired && cursor === "";
      const response = await request(path, ...args);
      if (recovery && response.ok) fixture.recovered = true;
      if (fixture.expired || !response.ok) return response;
      return Response.json({ ...await response.json(), nextCursor: "expired-test-cursor" });
    };
  });
  try {
    await click('button[aria-label="Обновить данные"]');
    await button("Далее", "main");
    await wait(() => window.netaroCursorFixture.recovered);
  } finally {
    await evaluate(() => {
      window.netaroCursorFixture.restore();
      delete window.netaroCursorFixture;
    });
  }
}

function totp(secret, offset = 0) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = secret.replace(/\s/g, "").split("").map(character => alphabet.indexOf(character)
    .toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map(value => parseInt(value, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + offset));
  const digest = createHmac("sha1", key).update(counter).digest();
  return String((digest.readUInt32BE(digest.at(-1) & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

try {
  await Promise.all(["Page.enable", "Runtime.enable", "Network.enable", "Audits.enable"].map(method => send(method)));
  if (cluster) await send("Security.setIgnoreCertificateErrors", { ignore: true });
  // A background headless tab does not receive DOM focus events by default.
  await send("Emulation.setFocusEmulationEnabled", { enabled: true });
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 980, deviceScaleFactor: 1, mobile: false });
  await send("Page.addScriptToEvaluateOnNewDocument", { source: "if (!localStorage.getItem('awgr.lang')) localStorage.setItem('awgr.lang', 'ru')" });
  await send("Page.navigate", { url: address.href });
  const start = await wait(() => document.querySelector("h1")?.textContent);
  if (start === "Вход в Netaro") {
    assert.equal(await evaluate(() => !!document.querySelector("#code")), false);
    await button("Войти");
    await textIn('[data-slot="field-error"]', "Заполните это поле.");
    assert.equal(await evaluate(() => document.activeElement?.id), "password");
    // Exercise the intermediate challenge with a synthetic response, then
    // reload the isolated test page for the real password-only sign-in.
    await evaluate(() => {
      const session = window.netaroSession;
      const request = session.request;
      session.request = (path, init, login) => login
        ? Promise.resolve(Response.json({ ok: false, need_code: true }))
        : request(path, init, login);
    });
    await fill("#password", "fixture");
    await button("Войти");
    await wait(() => document.activeElement?.id === "code" && document.activeElement.required);
    await fill("#code", "12");
    await button("Войти");
    await textIn('[data-slot="field-error"]', "Введите шестизначный код.");
    assert.equal(await evaluate(() => document.querySelector("#code").validity.valid), false);
    await send("Page.reload");
    await wait(() => document.querySelector("#password") && !document.querySelector("#code"));
    await fill("#password", password);
    await button("Войти");
  }
  await heading("Обзор сети");
  await shown("[data-map-inspector]");
  await evaluate(() => document.querySelector('header [aria-label="Обновить данные"]').focus());
  await textIn('[role="tooltip"]', "Обновить данные");
  await evaluate(() => document.activeElement.blur());
  await wait(() => !document.querySelector('[role="tooltip"]'));
  const demo = await evaluate(async () => {
    const meta = document.querySelector('meta[name="netaro-base"]').content;
    const response = await window.netaroSession.request(meta + "/api/v1/map");
    const { routers } = await response.json();
    const gateway = meta || (document.querySelector('meta[name="netaro-workspace"]').content === "cluster" ? "/nodes/" + routers[0].id : "");
    const system = await window.netaroSession.request(gateway + "/api/v1/views/system");
    return system.ok && (await system.json()).demo === true;
  });
  assert.equal(demo, true, "Mutating scenarios require a DRY_RUN VPN gateway.");
  await textIn("header", "Деморежим");

  if (process.env.NETARO_MAP_BENCHMARK) {
    assert.ok(!cluster, "The synthetic map needs a standalone demo");
    const { benchmarkMap } = await import("./console_map_benchmark.mjs");
    await benchmarkMap({ send, evaluate, wait, click }, Number(process.env.NETARO_MAP_BENCHMARK));
    assert.deepEqual(errors, []);
    // Discard the fixture before exercising the real API.
    await send("Page.reload");
    await heading("Обзор сети");
    await shown("[data-map-inspector]");
  }

  // Programmatic clicks bypass invisible elements overlapping the icon rail.
  const sidebarToggle = 'header button[aria-label="Переключить боковую панель"]';
  const expanded = '[data-slot="sidebar"][data-state="expanded"]';
  const initiallyExpanded = await evaluate(selector => !!document.querySelector(selector), expanded);
  if (initiallyExpanded) await click(sidebarToggle);
  await shown('[data-slot="sidebar"][data-state="collapsed"]');
  await shown('nav [data-sidebar="separator"]');
  const blockedLinks = await evaluate(async () => {
    const nav = document.querySelector('nav[aria-label="Разделы панели"]');
    await Promise.all(nav.closest('[data-slot="sidebar"]').getAnimations({ subtree: true })
      .filter(animation => animation instanceof CSSTransition).map(animation => animation.finished.catch(() => {})));
    const links = Array.from(nav.querySelectorAll("a"));
    if (!links.length) throw new Error("Missing sidebar links");
    return links.filter(link => {
      const { x, y, width, height } = link.getBoundingClientRect();
      return !link.contains(document.elementFromPoint(x + width / 2, y + height / 2));
    }).map(link => link.getAttribute("aria-label"));
  });
  assert.deepEqual(blockedLinks, [], "Every collapsed navigation icon should be clickable");
  if (initiallyExpanded) await click(sidebarToggle);

  const readTheme = () => evaluate(() => {
    const root = document.documentElement;
    const style = getComputedStyle(root);
    return {
      dark: root.classList.contains("dark"),
      background: style.getPropertyValue("--background").trim(),
      primary: style.getPropertyValue("--primary").trim(),
      radius: style.getPropertyValue("--radius").trim(),
      font: getComputedStyle(document.body).fontFamily,
      heading: getComputedStyle(document.querySelector("main h1")).fontFamily,
    };
  });
  await click('button[aria-keyshortcuts~="Control+k"]');
  await fill('[data-slot="command-input"]', "Списки маршрутизации");
  await textIn('[data-slot="command-item"][data-selected="true"]', "Списки маршрутизации");
  await click('[data-slot="command-item"][data-selected="true"]');
  await heading("Маршрутизация");
  await wait(() => location.hash === "#/routing/lists");
  await section("overview", "Обзор сети");

  const routingSections = 'nav button[aria-label="Разделы: Маршрутизация"]';
  await click(routingSections);
  await shown('nav a[href="#/routing/lists"]');
  await click('nav a[href="#/routing/lists"]');
  await wait(() => location.hash === "#/routing/lists");
  await shown('nav a[href="#/routing/lists"][aria-current="page"]');
  await click(routingSections);
  await section("overview", "Обзор сети");

  await shown("[data-map-inspector]");
  assert.equal(await evaluate(() => !!document.querySelector("#map-mode, [data-spatial-host], main [data-slot=chart]")), false, "Overview shows the connection map without a mode switch or chart");

  await section("nodes", "Шлюзы");
  await shown("table");
  if (cluster) {
    await section("users", "Пользователи");
    await button("Добавить пользователя");
    await fill('[role="dialog"] input[name="name"]', prefix + " user");
    await button("Добавить", '[role="dialog"]');
    await textIn("main", prefix + " user");
    const dialog = '[role="dialog"]';
    const owner = await wait(() => location.hash.match(/^#\/users\/([^/]+)$/)?.[1]);
    const readUsers = () => evaluate(async () => {
      const response = await window.netaroSession.request("/api/v1/cluster/users");
      if (!response.ok) throw new Error("Cannot read users: " + response.status);
      return (await response.json()).items;
    });
    const beforeDevice = await readUsers();
    assert.equal(beforeDevice.find(user => user.id === owner)?.name, prefix + " user");
    await button("Добавить устройство", "main");
    await textIn(dialog, "Владелец: " + prefix + " user");
    await textIn(dialog + " label", "Название устройства");
    await button("Отмена", dialog);
    assert.deepEqual(await readUsers(), beforeDevice, "Cancel leaves users and devices unchanged");
    await button("Добавить устройство", "main");
    await fill(dialog + ' input[name="name"]', "Browser");
    await button("Добавить устройство", dialog);
    await textIn(dialog, "Выдать VPN-профиль");
    await button("Отмена", dialog);
    await textIn("table", "Browser");
    await click("main tbody tr td:nth-child(2)");
    await textIn(dialog, "У этого устройства пока нет VPN-профилей.");
    await button("Закрыть", dialog);
    apiSeen("cluster/users", 201);
    apiSeen("cluster/users/" + owner + "/devices");
    assert.deepEqual(await readUsers(), beforeDevice.map(user => user.id === owner
      ? { ...user, deviceCount: user.deviceCount + 1 } : user),
      "Adding a device must only update its owner's device count");
    const deviceMenu = async label => {
      await click('main tbody tr button[aria-label^="Действия"]');
      await accountItem(label);
    };
    await button("Выдать профиль", "main table");
    await click('[role="dialog"] [role="combobox"][name="node"]');
    const gateway = await wait(() => {
      const option = document.querySelector('[role="option"][data-value]:not([data-value=""])');
      return option && { id: option.dataset.value, name: option.textContent };
    });
    await fill(dialog + ' [role="combobox"][name="node"]', gateway.id);
    await button("Сохранить", dialog);
    await textIn(dialog, "Выпуск VPN-профиля");
    await button("Выпустить ссылку", dialog);
    await textIn(dialog, "Выпустить ссылку на профили?");
    await textIn(dialog, "Устройство: Browser");
    await textIn(dialog, "24 часов");
    await textIn(dialog, "без входа");
    await button("Выпустить ссылку", dialog);
    await textIn(dialog, "Ссылка на профили");
    await shown(dialog + " input[readonly]");
    await textIn(dialog, "Копировать ссылку");
    await shown(dialog + " time[datetime]");
    const bundleReady = await evaluate(async node => {
      const url = document.querySelector('[role="dialog"] input[readonly]').value;
      const link = document.querySelector('[role="dialog"] a[target="_blank"]');
      if (link?.href !== url || new URL(url).origin !== location.origin) return false;
      const response = await fetch(url);
      if (!response.ok) return false;
      const bundle = new DOMParser().parseFromString(await response.text(), "text/html");
      return [...bundle.querySelectorAll("a[href]")].some(link => link.getAttribute("href").endsWith("/" + node));
    }, gateway.id);
    assert.equal(bundleReady, true, "The issued bundle already contains the gateway profile");
    await button("Закрыть", dialog);
    await textIn("table", gateway.name);
    await deviceMenu("Отозвать · " + gateway.name);
    await button("Отмена", '[role="dialog"]');
    await deviceMenu("Отозвать · " + gateway.name);
    await button("Отозвать", '[role="dialog"]');
    await wait(async node => {
      const user = location.hash.split("/").at(-1);
      const response = await window.netaroSession.request("/api/v1/cluster/users/" + user);
      if (!response.ok) return false;
      const { devices } = await response.json();
      const device = devices.find(item => item.name === "Browser");
      return device?.profiles.some(profile => profile.node === node && profile.status === "revoked" && profile.revoked === true);
    }, gateway.id);
    await textIn("main", "Устройств: 1 · VPN-профилей: 0");
    assert.equal((await readUsers()).find(user => user.id === owner).profileCount, 0);
  }

  await section("exits", "Выходы");
  await button("Добавить выход");
  await fill('[role="dialog"] input[name="name"]', prefix + " exit");
  await fill('[role="dialog"] [role="combobox"][name="kind"]', "warp");
  await wait(() => {
    const form = document.querySelector('[role="dialog"] form');
    return form?.querySelector('button[name="warp_tos"], [id$="-warp_tos"]')?.getClientRects().length &&
      form.querySelector('textarea[name="config"]').disabled &&
      form.querySelector('input[name="config_file"]').disabled;
  });
  assert.equal(await evaluate(() => document.querySelector('[role="dialog"] form').checkValidity()), false);
  await click('[role="dialog"] button[id$="-warp_tos"]');
  await evaluate(() => {
    const session = window.netaroSession;
    const fixture = window.netaroWarpFixture = { original: session.request };
    session.request = (path, init, ...args) => {
      if (init?.method !== "POST" || !path.endsWith("/api/v1/exits"))
        return fixture.original.call(session, path, init, ...args);
      fixture.body = JSON.parse(init.body);
      return Promise.resolve(Response.json({ code: "err.warp_registration" }, { status: 502 }));
    };
  });
  try {
    await button("Добавить выход", '[role="dialog"]');
    const payload = await wait(() => window.netaroWarpFixture.body);
    assert.equal(payload.kind, "warp");
    assert.equal(payload.warp_tos, true);
    assert.equal("config" in payload, false);
    await shown('[role="dialog"] [role="alert"]');
  } finally {
    await evaluate(() => {
      window.netaroSession.request = window.netaroWarpFixture.original;
      delete window.netaroWarpFixture;
    });
  }
  await fill('[role="dialog"] [role="combobox"][name="kind"]', "socks5");
  await fill('[role="dialog"] textarea[name="config"]', "socks5://127.0.0.1:9");
  await button("Добавить выход", '[role="dialog"]');
  await textIn("table", prefix + " exit");

  const gatewayRead = async path => evaluate(async endpoint => {
    const meta = document.querySelector('meta[name="netaro-base"]').content;
    const session = window.netaroSession;
    const { routers } = await session.request(meta + "/api/v1/map").then(response => response.json());
    const base = document.querySelector('meta[name="netaro-workspace"]').content === "cluster" ? "/nodes/" + routers[0].id : meta;
    const response = await session.request(base + "/api/v1/" + endpoint);
    if (!response.ok) throw new Error("Cannot read " + endpoint + ": " + response.status);
    return response.json();
  }, path);
  const testExit = (await gatewayRead("exits")).items.find(row => row.name === prefix + " exit");
  assert.ok(testExit, "The client journey starts with a configured exit");
  await wait(name => {
    const row = [...document.querySelectorAll("main tbody tr")].find(entry => entry.textContent.includes(name));
    const action = row?.querySelector("td:nth-child(2)");
    if (!action) return false;
    action.click();
    return true;
  }, testExit.name);
  await button("Проверить доступность");
  await textIn('[role="dialog"]', "Проверка выполнена в деморежиме.");
  await textIn('[role="dialog"]', testExit.name);
  await button("Открыть операцию в журнале", '[role="dialog"]');
  await textIn("main", "Проверка выхода");
  await textIn("main", "Успешно");


  await section("clients", "Клиенты");
  if ((await gatewayRead("clients")).total === 0) {
    await textIn("main", "На шлюзе пока нет клиентов");
    await button("Добавить клиента");
    await fill('[role="dialog"] input[name="name"]', prefix + " baseline");
    await button("Создать клиента", '[role="dialog"]');
    await textIn("main [data-slot=card-title]", prefix + " baseline");
    await button("Все клиенты");
  }
  const longClientName = prefix + " " + "Ж".repeat(60 - prefix.length - 1);
  await shown("main table");
  await expectResourcePolling("clients");
  await expectClientCursorRecovery();
  await button("Добавить клиента");
  await fill('[role="dialog"] input[name="name"]', prefix + " cancelled");
  const countBeforeCancel = (await gatewayRead("clients")).total;
  await button("Закрыть", '[role="dialog"]');
  await button("Продолжить редактирование", '[role="alertdialog"][data-state="open"]');
  await wait(() => document.activeElement?.name === "name");
  assert.equal(await evaluate(() => document.activeElement.value), prefix + " cancelled");
  assert.equal((await gatewayRead("clients")).total, countBeforeCancel, "Continuing a draft must not submit it");
  await button("Отмена", '[role="dialog"]');
  await wait(() => !document.querySelector('[role="dialog"]'));
  assert.equal(await evaluate(name => document.querySelector("main table")?.textContent.includes(name), prefix + " cancelled"), false);
  await button("Добавить клиента");
  await fill('[role="dialog"] input[name="name"]', longClientName);
  await fill('[role="dialog"] input[name="host"]', "unconfigured.invalid");
  await button("Создать клиента", '[role="dialog"]');
  await shown('[role="dialog"] input[name="host"][aria-invalid="true"]');
  await shown('[role="dialog"] [data-slot="field-error"]');
  await fill('[role="dialog"] input[name="host"]', "");
  await button("Создать клиента", '[role="dialog"]');
  await textIn("main [data-slot=card-title]", longClientName);
  if (process.env.NETARO_CONSOLE_TEST_MOBILE === "1") {
    await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await wait(() => {
      const title = document.querySelector("main [data-slot=card-title]");
      return document.documentElement.scrollWidth <= 390 && title.scrollWidth <= title.clientWidth + 1;
    });
    await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 980, deviceScaleFactor: 1, mobile: false });
  }
  const clientId = await evaluate(() => location.hash.split("/").at(-1));
  await expectResourcePolling("clients", `clients/${clientId}`);
  await expectClientCursorRecovery();
  await fill('main input[aria-label="Имя или VPN-адрес"]', longClientName);
  await shown('main a[href="#/clients/' + clientId + '"][aria-current="page"]');
  await textIn("main [data-slot=card-title]", longClientName);
  await fill('main input[aria-label="Имя или VPN-адрес"]', "");
  await button("Выдать профиль");
  await shown('[role="dialog"] [data-access-qr] img');
  await textIn('[role="dialog"]', "Копировать ссылку vpn://");
  await textIn('[role="dialog"]', "Копировать конфигурацию");
  const qrWidth = () => evaluate(() => document.querySelector('[data-access-qr] img').offsetWidth);
  const initialWidth = await qrWidth();
  await button("Увеличить QR-код", '[role="dialog"]');
  await textIn('[role="dialog"]', "Уменьшить QR-код");
  assert.ok(await qrWidth() > initialWidth, "Profile QR expands");
  await button("Уменьшить QR-код", '[role="dialog"]');
  await textIn('[role="dialog"]', "Увеличить QR-код");
  assert.equal(await qrWidth(), initialWidth);
  await button("Закрыть", '[role="dialog"]');
  await button("Маскировка");
  await fill('[role="dialog"] [role="combobox"][name="preset"]', "server");
  await button("Сохранить", '[role="dialog"]');
  const clientConfiguration = () => gatewayRead(`clients/${clientId}/configuration`);
  await button("История клиента", "main");
  await textIn("main", "В журнале пока нет записей по этому клиенту.");
  if (!cluster) {
    const clientDialog = '[role="dialog"]';
    for (const [action, enabled] of [["disable", false], ["enable", true]]) {
      await section("clients", "Клиенты");
      await fill('main input[placeholder="Имя или VPN-адрес"]', longClientName);
      await textIn("main table", longClientName);
      await wait(name => {
        const row = [...document.querySelectorAll("main table tbody tr")].find(row => row.textContent.includes(name));
        const selection = row?.querySelector('[role="checkbox"]');
        if (!selection || selection.disabled) return false;
        if (selection.getAttribute("aria-checked") === "false") selection.click();
        return true;
      }, longClientName);
      await button("Изменить доступ (1)", "main");
      await fill(clientDialog + ' [role="combobox"][name="access"]', action);
      await button("Предпросмотр", clientDialog);
      await textIn(clientDialog, "Проверьте изменения перед сохранением");
      await textIn(clientDialog, longClientName);
      await button("Применить", clientDialog);
      await textIn(clientDialog, "Настройки сохранены.");
      assert.equal((await clientConfiguration()).enabled, enabled, "Bulk access updates the selected peer");
      await button("Закрыть", clientDialog);
    }
    await evaluate(id => { location.hash = "#/clients/" + id; }, clientId);
    await textIn("main [data-slot=card-title]", longClientName);
    await button("История клиента", "main");
    await textIn("main", "Включён → Отключён");
  }

  const expiry = Date.parse("2090-05-10T23:59:59Z") / 1000;
  await send("Emulation.setTimezoneOverride", { timezoneId: "UTC" });
  await button("Настроить");
  await fill('[role="dialog"] input[name="expires"]', "2090-05-10");
  await fill('[role="dialog"] input[name="quota_gb"]', "10.5");
  await click('[role="dialog"] input[role="switch"][name="enabled"]:checked');
  await button("Сохранить", '[role="dialog"]');
  await wait(() => !document.querySelector('[role="dialog"]'));
  assert.equal((await clientConfiguration()).enabled, false);
  assert.equal((await clientConfiguration()).limits.expires, expiry);
  await send("Emulation.setTimezoneOverride", { timezoneId: "Asia/Yekaterinburg" });
  await button("Настроить");
  await shown('[role="dialog"] input[role="switch"][name="enabled"]:not(:checked)');
  const displayedExpiry = await evaluate(() => document.querySelector('[role="dialog"] input[name="expires"]').value);
  await fill('[role="dialog"] input[name="name"]', prefix + " device");
  await click('[role="dialog"] input[role="switch"][name="enabled"]');
  await button("Сохранить", '[role="dialog"]');
  await textIn("main", prefix + " device");
  assert.equal((await clientConfiguration()).enabled, true);
  assert.equal((await clientConfiguration()).limits.expires, expiry, "Saving unrelated client changes preserves the exact expiry timestamp");
  assert.equal(displayedExpiry, "2090-05-11", "The expiry field shows the date in the browser's timezone");
  await button("Настроить");
  await fill('[role="dialog"] input[name="expires"]', "");
  await button("Сохранить", '[role="dialog"]');
  await wait(() => !document.querySelector('[role="dialog"]'));
  assert.equal((await clientConfiguration()).limits.expires ?? 0, 0, "Clearing the date removes the expiry");
  await send("Emulation.setTimezoneOverride", { timezoneId: "" });
  apiSeen(`clients/${clientId}/profile`);
  if ((await gatewayRead(`clients/${clientId}`)).share_url) {
    await button("Заменить ссылку");
    await textIn('[role="dialog"]', "перестанет работать");
    await button("Заменить ссылку", '[role="dialog"]');
    await textIn('[role="dialog"]', "Ссылка на VPN-профиль");
    await shown('[role="dialog"] code');
    await button("Закрыть", '[role="dialog"]');
    await button("Отозвать ссылку");
    await button("Отозвать", '[role="dialog"]');
    await wait(() => !document.querySelector('[role="dialog"]'));
    assert.ok(!(await gatewayRead(`clients/${clientId}`)).share_url);
  }
  await button("Выпустить ссылку");
  await button("Выпустить ссылку", '[role="dialog"]');
  await textIn('[role="dialog"]', "Ссылка на VPN-профиль");
  await shown('[role="dialog"] code');
  if (cluster) {
    const saved = (await gatewayRead(`clients/${clientId}`)).share_url;
    assert.ok(await evaluate(async saved => {
      const url = document.querySelector('[role="dialog"] code').textContent.trim();
      if (url !== saved || new URL(url).origin !== location.origin) return false;
      const response = await fetch(url, { credentials: "omit" });
      return response.ok && !response.redirected && response.headers.get("content-type")?.includes("text/html");
    }, saved), "Issued and saved client links open anonymously on the browser origin");
  }
  await button("Закрыть", '[role="dialog"]');
  await button("Отозвать ссылку");
  await button("Отмена", '[role="dialog"]');
  await button("Отозвать ссылку");
  await button("Отозвать", '[role="dialog"]');
  await wait(() => ![...document.querySelectorAll("main button")].some(button => button.textContent.trim() === "Отозвать ссылку"));


  await button("Назначить выход");
  await fill('[role="dialog"] [role="combobox"][name="outbound"]', testExit.id);
  await button("Отмена", '[role="dialog"]');
  assert.equal((await clientConfiguration()).policy.outbound, "inherit");

  await button("Назначить выход");
  await fill('[role="dialog"] [role="combobox"][name="outbound"]', testExit.id);
  await button("Сохранить", '[role="dialog"]');
  await textIn("main", testExit.name);
  const configuration = await clientConfiguration();
  assert.equal(configuration.policy.outbound, testExit.id);
  assert.equal(configuration.limits.quota, 10.5 * 1024 ** 3);

  await button("Проверить маршрут");
  await shown('[role="dialog"] input[placeholder="example.net"]');
  assert.equal(await evaluate(() => document.querySelector('[role="dialog"] [role="combobox"][id$="-client"]') !== null), false);
  await fill('[role="dialog"] input[placeholder="example.net"]', "invalid");
  await button("Проверить", '[role="dialog"]');
  await shown('[role="dialog"] input[aria-invalid="true"]');
  await fill('[role="dialog"] input[placeholder="example.net"]', "203.0.113.42");
  await button("Проверить", '[role="dialog"]');
  await wait(name => {
    const result = [...document.querySelectorAll('[role="dialog"] dt')].find(label => label.textContent === "Выход по действующей политике");
    return result?.nextElementSibling?.textContent === name;
  }, testExit.name);
  assert.equal(await evaluate(() => location.hash), "#/clients/" + clientId, "The client journey stays in the client record");
  await button("Закрыть", '[role="dialog"]');

  await section("routing", "Маршрутизация");
  const [third, fourth] = randomUUID().split("-").at(-1).match(/../g).map(value => parseInt(value, 16));
  const destination = `198.19.${third}.${fourth}`;
  const ruleName = prefix + " rule";
  const listName = prefix + " route destinations";
  const routeExitName = prefix + " route exit";
  const ruleForm = 'main section[aria-label="Добавить правило"]';
  const ruleDialog = '[role="dialog"]';

  await button("Добавить правило");
  await fill(ruleForm + ' input[name="comment"]', ruleName);
  await button("Создать выход", ruleForm);
  await fill(ruleDialog + ' input[name="name"]', routeExitName);
  await fill(ruleDialog + ' [role="combobox"][name="kind"]', "socks5");
  await fill(ruleDialog + ' textarea[name="config"]', "socks5://127.0.0.1:19082");
  await button("Добавить выход", ruleDialog);
  await wait(() => !document.querySelector('[role="dialog"]'));
  await shown(ruleForm + ' input[name="comment"]');
  const newExit = (await gatewayRead("exits")).items.find(row => row.name === routeExitName);
  assert.ok(newExit);
  assert.equal(await evaluate(() => document.querySelector('main section[aria-label="Добавить правило"] [role="combobox"][name="outbound"]').value), newExit.id);

  await button("Создать список", ruleForm);
  await button("Создать вручную", ruleDialog);
  await fill(ruleDialog + ' input[name="name"]', listName + " cancelled");
  await fill(ruleDialog + ' textarea[name="source"]', destination + "/32");
  await button("Отмена", ruleDialog);
  await wait(() => !document.querySelector('[role="dialog"]'));
  await shown(ruleForm + ' input[name="comment"]');
  assert.ok(!(await gatewayRead("routing/lists")).items.some(row => row.name === listName + " cancelled"));
  assert.deepEqual(await evaluate(() => {
    const form = document.querySelector('main section[aria-label="Добавить правило"] form');
    const data = new FormData(form);
    return [data.get("comment"), data.get("outbound")];
  }), [ruleName, newExit.id]);

  await button("Создать список", ruleForm);
  await button("Создать вручную", ruleDialog);
  await fill(ruleDialog + ' input[name="name"]', listName);
  await fill(ruleDialog + ' textarea[name="source"]', destination + "/32");
  await button("Сохранить", ruleDialog);
  await textIn(ruleForm, listName);
  const newList = (await gatewayRead("routing/lists")).items.find(row => row.name === listName);
  assert.ok(newList);
  assert.deepEqual(await evaluate(() => new FormData(document.querySelector('main section[aria-label="Добавить правило"] form')).getAll("lists")), [newList.id]);
  await button("Сохранить", ruleForm);
  await textIn("table", ruleName);
  const appliedRule = (await gatewayRead("routing/policy/configuration")).policy.rules.find(row => row.comment === ruleName);
  assert.equal(appliedRule.outbound, newExit.id);
  assert.deepEqual(appliedRule.lists, [newList.id]);
  assert.equal(await evaluate(() => location.hash), "#/routing");

  await button("Проверить маршрут", "main");
  await fill(ruleDialog + ' input[placeholder="example.net"]', destination);
  await button("Проверить", ruleDialog);
  await wait((expectedExit, expectedRule) => {
    const fields = [...document.querySelectorAll('[role="dialog"] dt')];
    const value = label => fields.find(field => field.textContent === label)?.nextElementSibling?.textContent;
    return value("Выход по действующей политике") === expectedExit && value("Сработало правило") === expectedRule;
  }, newExit.name, ruleName);
  await textIn(ruleDialog, listName);
  await button("Закрыть", ruleDialog);
  assert.equal(await evaluate(() => location.hash), "#/routing", "Routing setup and verification stay on Rules");

  await wait(name => {
    const row = [...document.querySelectorAll("main tbody tr")].find(entry => entry.textContent.includes(name));
    const actions = row?.querySelector('button[aria-label^="Действия"]');
    if (!actions) return false;
    actions.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, cancelable: true, button: 0 }));
    return true;
  }, ruleName);
  await accountItem("Проверить маршрут");
  await textIn(ruleDialog, ruleName);
  await fill(ruleDialog + ' input[placeholder="example.net"]', "203.0.113.240");
  await button("Проверить", ruleDialog);
  await textIn(ruleDialog, "выбранное правило не сработало");
  await button("Закрыть", ruleDialog);

  await button("Правила страны");
  const presets = (await gatewayRead("views/routing")).country_presets;
  const escapeEditor = async () => {
    for (const type of ["keyDown", "keyUp"]) {
      await send("Input.dispatchKeyEvent", { type, key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    }
  };

  await click('[role="dialog"] [role="combobox"][name="countryCode"]');
  const offered = await wait(() => {
    const items = [...document.querySelectorAll('[role="option"][data-value]')];
    return items.length && items.map(item => item.dataset.value).sort();
  });
  await escapeEditor();
  await wait(() => !document.querySelector('[role="listbox"]'));
  assert.deepEqual(offered, Object.keys(presets).sort(), "The preset picker lists only presets configured by the gateway");
  await button("Отмена", '[role="dialog"]');

  await button("Списки");
  await textIn("table", listName);
  await expectResourcePolling("routing/lists");
  await button(listName, "table");
  await textIn(ruleDialog, destination);
  await button("Закрыть", ruleDialog);
  await button("Правила клиентов");
  await button(prefix + " device");
  await fill('[role="dialog"] [role="combobox"][name="rules_mode"]', "custom");
  await button("Сохранить", '[role="dialog"]');
  await button(prefix + " device");
  await button("Добавить правило клиента", '[role="dialog"]');
  await fill('[role="dialog"] input[name="comment"]', prefix + " own rule");
  await button("Сохранить", '[role="dialog"]');
  await button("Адреса");
  await shown("table");
  await button("Проверка маршрута");
  await fill('input[placeholder="example.net"]', "192.0.2.1");
  await button("Проверить");
  await textIn("main", "Выход по действующей политике");

  const benchmarkChart = process.env.NETARO_CHART_BENCHMARK === "1";
  const chartMetrics = async () => {
    const { metrics } = await send("Performance.getMetrics");
    return Object.fromEntries(metrics.map(({ name, value }) => [name, value]));
  };
  let chartStart;
  if (benchmarkChart) {
    assert.ok(!cluster, "The synthetic history needs a standalone demo");
    await send("Performance.enable");
    await evaluate(() => {
      const session = window.netaroSession;
      const request = session.request;
      const points = Array.from({ length: 450 }, (_, i) => ({
        at_ms: 1740000000000 + 2000 * i, rxBps: i % 50, txBps: i % 70, latency_ms: i % 13,
      }));
      session.request = async (path, ...args) => {
        if (!new URL(path, location.origin).pathname.endsWith("/exits/direct/history")) {
          return request.call(session, path, ...args);
        }
        session.request = request;
        return Response.json({ step_ms: 2000, points });
      };
    });
    chartStart = await chartMetrics();
  }
  await section("traffic", "Трафик");
  await shown('[role="combobox"][aria-label="Период трафика"]');
  if (benchmarkChart || process.env.NETARO_CONSOLE_TEST_CHART === "1") {
    await shown('[data-slot="chart"] .recharts-area-area');
    if (benchmarkChart) {
      await wait(() => document.querySelectorAll("main .recharts-area-curve").length === 3);
      await evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true)))));
      const end = await chartMetrics();
      console.log({ chartPoints: 450, layouts: end.LayoutCount - chartStart.LayoutCount,
        scriptMs: 1000 * (end.ScriptDuration - chartStart.ScriptDuration) });
      assert.equal(await evaluate(() => document.querySelectorAll(".recharts-cartesian-grid-vertical line").length), 0);
    }
    const expectSeries = async (keys, axes) => {
      await wait((count, axisCount) =>
        document.querySelectorAll("main .recharts-area-area").length === count &&
        document.querySelectorAll("main .recharts-yAxis").length === axisCount, keys.length, axes);
      assert.deepEqual(await evaluate(() => Array.from(
        document.querySelectorAll('main [data-series][aria-pressed="true"]'), node => node.dataset.series)), keys);
    };
    await expectSeries(["rx", "tx", "latency"], 2);
    const strokes = await evaluate(() => {
      const stroke = node => {
        const { stroke, strokeDasharray } = getComputedStyle(node);
        return [stroke, strokeDasharray];
      };
      return Array.from(document.querySelectorAll("main [data-series]"), button => [
        stroke(button.querySelector(".series-mark path")),
        stroke(document.querySelector(`.plot-${button.dataset.series} .recharts-area-curve`)),
      ]);
    });
    for (const [legend, line] of strokes) assert.deepEqual(legend, line);
    const patternCount = await evaluate(() => document.documentElement.matches(".modern,.amber") ? 1 : 3);
    assert.equal(new Set(strokes.map(([, line]) => line[1])).size, patternCount);
    await click('main [data-series="latency"]');
    await expectSeries(["rx", "tx"], 1);
    await click('main [data-series="rx"]');
    await expectSeries(["tx"], 1);
    await click('main [data-series="latency"]');
    await click('main [data-series="tx"]');
    await expectSeries(["latency"], 1);
    await click('main [data-series="latency"]');
    await expectSeries(["latency"], 1);
    await click('main [data-series="rx"]');
    await click('main [data-series="tx"]');
    await expectSeries(["rx", "tx", "latency"], 2);
  }
  if (process.env.NETARO_CONSOLE_TEST_CHART === "1") {
    const picker = '[role="combobox"][aria-label="Период трафика"]';
    for (const range of ["15m", "3mo"]) {
      await fill(picker, range);
      await wait((selector, value) => document.querySelector(selector)?.value === value &&
        !!document.querySelector('main [aria-busy="false"] [data-slot="chart"] .recharts-area-curve'), picker, range);
    }
  }
  await fill('[role="combobox"][aria-label="Период трафика"]', "1h");
  await section("events", "Журнал");
  await shown("table");
  await button("Операции");
  await shown("table");
  await click('main tbody tr td:first-child button');
  await button("Технические детали");
  await shown("main [data-json-result]");
  await button("← Все операции");


  await section("server", "VPN-сервер");
  await button("Защита сервера");
  await click('main [data-notifications] [data-slot="accordion-trigger"]');
  const events = 'main [data-notifications]';
  const selection = () => evaluate(() =>
    [...document.querySelectorAll('main [data-notifications] [role="group"] label:not(:first-child) [role="checkbox"]')]
      .map(box => box.ariaChecked === "true"));
  const initialSelection = await selection();
  assert.equal(initialSelection.length, 28);
  if (!initialSelection.every(Boolean)) await button("Выбрать все", events);
  assert.ok((await selection()).every(Boolean));
  await button("Снять выбор", events);
  assert.ok(!(await selection()).some(Boolean));
  await click(events + ' [role="group"] label:first-child [role="checkbox"]');
  const grouped = await selection();
  assert.ok(grouped.some(Boolean) && !grouped.every(Boolean));
  if (grouped.every((v, i) => v === initialSelection[i])) await button("Снять выбор", events);
  await textIn("main", "Сохранить уведомления");
  assert.ok(!await evaluate(() => document.querySelector("main").textContent.includes("Применить на 120 секунд")));
  await send("Page.reload");
  await shown("main [data-notifications]");
  await button(cluster ? "Выбор и сохранение шаблона" : "Локальные шаблоны", "main");
  await shown("#template-name");
  if (cluster) {
    await button("Управление шаблонами");
    await heading("Настройки кластера");
    await button("Проверить все шлюзы");
    await textIn("main", "Нет свежей копии Telegram");
  } else {
    await section("settings", "Настройки");
  }
  await button("Безопасность", "main");
  await textIn("main", "Правила входа в панель и API");
  await button("Сохранить правила входа");
  await shown("#netaro-approval-password");
  await fill("#netaro-approval-password", password);
  await button("Подтвердить", '[role="dialog"]:has(#netaro-approval-password)');
  await textIn("body", "Готово");
  apiSeen("system/security/reconfirm");
  if (!cluster) await section("server", "VPN-сервер");
  await button("Журнал безопасности", "main");
  await textIn("main", "Журнал безопасности");
  await textIn("main", "Изменены правила входа");
  if (cluster) {
    await section("server", "VPN-сервер");
    await button("Журнал безопасности", "main");
  }
  const journals = ["server/protection/events"];
  if (cluster) journals.push("system/security/events");
  for (const path of journals) {
    const due = Date.now() + 16_000;
    while (!responses.some(r => r.path.endsWith("/api/v1/" + path) && r.status === 200) && Date.now() < due) {
      await new Promise(resolve => setTimeout(resolve, 125));
    }
    apiSeen(path);
  }

  await button("DNS");
  await button("Расширенные настройки DNS");
  await shown('[role="dialog"] input[name="client_dns"]');
  const dns = await evaluate(async () => {
    const meta = document.querySelector('meta[name="netaro-base"]').content;
    const session = window.netaroSession;
    const { routers } = await session.request(meta + "/api/v1/map").then(response => response.json());
    const base = document.querySelector('meta[name="netaro-workspace"]').content === "cluster" ? "/nodes/" + routers[0].id : meta;
    const { client_dns } = await session.request(base + "/api/v1/server/configuration").then(response => response.json());
    return { stored: client_dns.join(", "), field: document.querySelector('[role="dialog"] input[name="client_dns"]').value };
  });
  assert.equal(dns.field, dns.stored, "DNS values are individually editable");
  await fill('[role="dialog"] input[name="client_dns"]', "not-an-address");
  await button("Сохранить", '[role="dialog"]');
  await shown('[role="dialog"] input[name="client_dns"][aria-invalid="true"]');
  await button("Отмена", '[role="dialog"]');
  await button("Интерфейс");
  await textIn("main", "Входящие и исходящие адреса");
  for (const label of ["Порт UDP", "MTU клиента", "Keepalive", "Основной IPv4", "Основной IPv6"]) {
    await textIn("main", label);
  }
  await button("Сгенерировать параметры");
  await shown('[role="dialog"] input[name="Jc"]');
  await button("Отмена", '[role="dialog"]');

  await section("settings", cluster ? "Настройки шлюза" : "Настройки");
  await checkTabLabels();
  await button("Изменить");
  await shown('[role="dialog"] input[name="panel_name"]');
  await escapeEditor();
  await wait(() => !document.querySelector('[role="dialog"]'));
  await button("Изменить");
  await fill('[role="dialog"] input[name="panel_name"]', prefix);
  await escapeEditor();
  await button("Продолжить редактирование", '[role="alertdialog"][data-state="open"]');
  await wait(() => document.activeElement?.name === "panel_name");
  assert.equal(await evaluate(() => document.querySelector('[role="dialog"] input[name="panel_name"]').value), prefix);
  await escapeEditor();
  await button("Закрыть без сохранения", '[role="alertdialog"][data-state="open"]');
  await button("Обслуживание");
  await button("Диагностика");
  await shown('[role="dialog"] [data-slot="accordion-trigger"]');
  await button("Закрыть", '[role="dialog"]');
  if (cluster) {
    await section("cluster", "Настройки кластера");
    await button("API и интеграции");
    await textIn("main", "GET /api/v1/monitoring/nodes");
    await button("Основное");
    const field = '[role="dialog"] input[name="url"]';
    await button("Изменить адрес");
    const previous = await evaluate(selector => document.querySelector(selector).value, field);
    await fill(field, "http://example.test/invalid");
    await button("Сохранить", '[role="dialog"]');
    await shown(field + '[aria-invalid="true"]');
    const custom = "https://[2001:db8::1]:9443";
    await fill(field, custom);
    await button("Сохранить", '[role="dialog"]');
    await textIn("main", custom);
    await button("Изменить адрес");
    await shown(field);
    assert.equal(await evaluate(selector => document.querySelector(selector).value, field), custom);
    await fill(field, previous);
    await button("Сохранить", '[role="dialog"]');
    await wait(value => !document.querySelector("main").textContent.includes(value) && !document.querySelector('[role="dialog"]'), custom);
  }
  await button("HTTPS");
  if (!cluster) {
    await button("Сертификат HTTPS");
    await fill('[role="dialog"] input[name="domain"]', prefix.toLowerCase().replace(/ /g, "-") + ".invalid");
    await button("Сохранить", '[role="dialog"]');
    await textIn('[role="dialog"]', "Сохранить настройки HTTPS?");
    await button("Отмена", '[role="dialog"]');
  }
  const tls = (await gatewayRead("views/system")).panel.tls;
  if (tls.acme_enabled === false) {
    await textIn("main", tls.source === "custom"
      ? "Для выпуска выберите Let’s Encrypt в настройках сертификата."
      : "Автоматический выпуск сертификата выключен.");
    assert.equal(await evaluate(() => [...document.querySelectorAll("main button")]
      .some(b => b.textContent.trim() === "Настроить HTTP-проверку")), false);
    // Demo mode disables issuance. Still exercise the read-only status endpoint.
    await gatewayRead("system/tls/web");
  } else {
    await button("Настроить HTTP-проверку");
    await textIn('[role="dialog"]', "Веб-сервер");
    await button("Закрыть", '[role="dialog"]');
  }
  if (cluster) await section("settings", "Настройки шлюза");
  await button("Резервные копии");
  await button("Скачать копию");
  await shown('[role="dialog"] input[name="password"]');
  await button("Отмена", '[role="dialog"]');
  await button("Восстановить из файла");
  await shown('[role="dialog"] input[type="file"]');
  await button("Отмена", '[role="dialog"]');
  await click('main button[aria-label="Обновить данные"]');

  if (process.env.NETARO_CONSOLE_TEST_BACKUP === "1") {
    const restored = await evaluate(async () => {
      const session = window.netaroSession;
      const base = document.querySelector('meta[name="netaro-base"]').content;
      const endpoint = base + "/api/v1/";
      async function post(name, data) {
        const response = await session.request(endpoint + name, {
          method: "POST", headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
          body: JSON.stringify(data),
        });
        if (!response.ok) throw new Error(name + ": " + response.status);
        return response;
      }
      const password = crypto.randomUUID();
      const encrypted = await post("system/backup/exports", { password }).then(response => response.json());
      const { backup } = await post("system/backup/decryptions", { data: encrypted.data, password }).then(response => response.json());
      if (backup.format !== "netaro-backup") return false;
      const preview = await post("system/backup/previews", { backup, server: false }).then(response => response.json());
      if (typeof preview.rulesBefore !== "number" || typeof preview.rulesAfter !== "number") return false;
      const receipt = await post("system/restores", { backup, server: false });
      const location = receipt.headers.get("Location");
      for (let attempt = 0; location && attempt < 30; attempt++) {
        const response = await session.request(location);
        if (!response.ok) return false;
        const { state } = await response.json();
        if (state === "succeeded") return true;
        if (state === "failed" || state === "unknown") return false;
        await new Promise(resolve => setTimeout(resolve, 300));
      }
      return receipt.status === 200;
    });
    assert.equal(restored, true, "Encrypted backup round-trip in DRY_RUN");
  }

  if (process.env.NETARO_CONSOLE_TEST_MOBILE === "1") {
    const width = 390;
    await send("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: true });
    await wait(() => !document.querySelector('[data-slot="sidebar"][data-state="expanded"]'));
    const mobileSidebar = '[data-slot="sidebar"][data-mobile="true"]';
    for (const [page, title] of [["clients", "Клиенты"], ["routing", "Маршрутизация"], ["traffic", "Трафик"], ["settings", cluster ? "Настройки шлюза" : "Настройки"]]) {
      await click('header button[aria-label="Переключить боковую панель"]');
      await click(mobileSidebar + ` nav a[href="#/${page}"]`);
      await heading(title);
      await wait(selector => !document.querySelector(selector), mobileSidebar);
      if (page === "clients") {
        await shown('main table tbody tr button[aria-label^="Действия"]');
        await checkDrawerDraft();
        await button("Фильтры");
        await shown('[role="menuitemradio"]');
        await click('[role="menuitemradio"][aria-checked="true"]');
        assert.equal(await evaluate(() => {
          const table = document.querySelector("main table");
          return table.scrollWidth <= table.parentElement.clientWidth;
        }), true, "Client identity, state and actions fit on mobile");
      }
      if (page === "routing" || page === "settings") await checkTabLabels();
      await wait(max => document.documentElement.scrollWidth <= max && innerWidth === max, width);
    }
    await button("Telegram");
    await button("Настроить Telegram");
    await shown('[role="dialog"] [data-slot="dialog-footer"] button[type="submit"]');
    await wait(() => {
      const footer = document.querySelector('[role="dialog"] [data-slot="dialog-footer"]');
      const rect = footer?.getBoundingClientRect();
      return rect?.top > 0 && rect.bottom <= innerHeight;
    });
    await button("Отмена", '[role="dialog"]');
    await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 980, deviceScaleFactor: 1, mobile: false });
  }

  await click(accountMenu);
  await shown('[role="menuitem"]');
  assert.deepEqual(await evaluate(() => [...document.querySelectorAll('[role="menuitem"]')].map(e => e.textContent.trim())), ["Настройки", "Выйти"]);
  await accountItem("Настройки");
  await heading("Настройки пользователя");
  const themePicker = 'main [role="combobox"][aria-label="Тема"]';
  const previousTheme = await wait(query => document.querySelector(query)?.value, themePicker);
  const checkHeader = async () => {
    assert.equal(await evaluate(() => document.querySelectorAll(
      'header [aria-label="Тема"], header button[title="Светлая тема"], header button[title="Тёмная тема"]'
    ).length), 0);
  };
  await fill(themePicker, "light");
  await wait(() => document.documentElement.dataset.theme === "light");
  const initialTheme = await readTheme();
  await checkHeader();
  await fill(themePicker, "dark");
  await wait(() => document.documentElement.dataset.theme === "dark");
  const fadingLabels = await evaluate(() => document.getAnimations()
    .filter(animation => animation instanceof CSSTransition && animation.transitionProperty === "color")
    .map(animation => animation.effect?.target?.tagName));
  assert.deepEqual(fadingLabels, [], "Theme changes must not fade labels across opposite backgrounds");
  const lightness = color => {
    const match = /^oklch\(([\d.]+)(%?) 0 0\)$/.exec(color);
    assert.ok(match, `Expected a neutral OKLCH color, received ${color}`);
    return Number(match[1]) / (match[2] ? 100 : 1);
  };
  for (const style of [initialTheme, await readTheme()]) {
    assert.equal(lightness(style.background), style.dark ? 0.145 : 1, "Preset background");
    assert.equal(lightness(style.primary), style.dark ? 0.922 : 0.205, "Preset primary");
    assert.match(style.radius, /^0?\.45rem$/, "Preset corner radius");
    assert.match(style.font, /Inter Variable/);
    assert.match(style.heading, /JetBrains Mono Variable/);
  }
  for (const [theme, color] of [["amber", "rgb(240, 135, 36)"], ["modern", "rgb(213, 180, 101)"], ["mono", "rgb(233, 233, 233)"]]) {
    await fill(themePicker, theme);
    await wait(name => document.documentElement.dataset.theme === name, theme);
    assert.equal(await evaluate(() => getComputedStyle(document.documentElement).colorScheme), "dark");
    assert.equal(await evaluate(() => {
      const probe = document.createElement("span");
      probe.style.color = "var(--primary)";
      document.body.append(probe);
      const value = getComputedStyle(probe).color;
      probe.remove();
      return value;
    }), color);
    assert.match(await evaluate(() => getComputedStyle(document.querySelector("#page-title")).fontFamily),
      theme === "amber" ? /League Gothic/ : /Geist Variable/);
    await checkHeader();
  }
  await send("Page.reload");
  await wait(query => document.querySelector(query)?.value === "mono" && document.documentElement.dataset.theme === "mono", themePicker);
  await fill(themePicker, "amber");
  await wait(() => document.documentElement.dataset.theme === "amber");
  await section("overview", "Обзор сети");
  await shown(".telemetry time");
  await checkHeader();
  assert.match(await evaluate(() => document.querySelector(".telemetry time").ariaLabel), /^\d{2}:\d{2}:\d{2} UTC$/);
  for (const width of [390, 1440]) {
    await send("Emulation.setDeviceMetricsOverride", { width, height: 980, deviceScaleFactor: 1, mobile: width === 390 });
    await wait(w => innerWidth === w && document.body.scrollWidth <= w, width);
    await wait(() => {
      const hub = document.querySelector('[data-synapse] [data-map-node="router"]');
      return hub && hub.firstElementChild.clientWidth >= 44 &&
        hub.querySelector("strong").clientWidth >= 40 &&
        hub.querySelector("small").clientWidth >= 40;
    });
  }
  await click(accountMenu);
  await accountItem("Настройки");
  await heading("Настройки пользователя");
  await fill(themePicker, previousTheme);
  await wait(name => name === "system"
    ? document.documentElement.matches(".light, .dark")
    : document.documentElement.dataset.theme === name, previousTheme);
  for (const [language, title] of [["en", "User settings"], ["zh", "用户设置"], ["ru", "Настройки пользователя"]]) {
    await fill('main [role="combobox"]', language);
    await heading(title);
    await wait(code => document.documentElement.lang === code && document.querySelector('main [role="combobox"]')?.value === code, language);
    if (language === "en") {
      await section("settings", cluster ? "Gateway settings" : "Settings");
      await checkTabLabels();
      await click('[aria-label="Administrator menu"]');
      await accountItem("Settings");
      await heading(title);
    }
  }
  await button("Сессии");
  await shown('main [role="listitem"]');
  await button("Данные браузера");
  await textIn("main", "Mozilla/");
  await button("Безопасность");
  await button("Изменить пароль");
  const passwordForm = '[role="dialog"]';
  const attempts = () => responses.filter(r => r.path.endsWith("/system/security/password")).length;
  const before = attempts();
  for (const [name, value] of [["current","example-current"],["new","example-new"],["confirmPassword","different-value"]])
    await fill(passwordForm + ` input[name="${name}"]`, value);
  await button("Сохранить", passwordForm);
  await textIn(passwordForm, "Пароли не совпадают");
  await wait(() => document.activeElement?.name === "confirmPassword" && document.activeElement.getAttribute("aria-invalid") === "true");
  assert.equal(attempts(), before);
  await click(passwordForm + ' [data-slot="dialog-close"]');
  await button("Закрыть без сохранения", '[role="alertdialog"][data-state="open"]');
  if (process.env.NETARO_CONSOLE_TEST_TOTP === "1") {
    await button("Подключить TOTP");
    const secret = await wait(() => document.querySelector('[role="dialog"] pre')?.textContent.trim());
    await fill('[role="dialog"] input[name="password"]', password);
    await fill('[role="dialog"] input[name="code"]', totp(secret));
    await button("Сохранить", '[role="dialog"]');
    await button("Отключить TOTP");
    await fill('[role="dialog"] input[name="code"]', totp(secret, 1));
    await button("Сохранить", '[role="dialog"]');
  }

  if (process.env.NETARO_CONSOLE_TEST_PASSKEY === "1") {
    await send("WebAuthn.enable");
    await send("WebAuthn.addVirtualAuthenticator", { options: {
      protocol: "ctap2", transport: "usb", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
    } });
    await button("Добавить ключ");
    await fill('[role="dialog"] input[name="name"]', prefix + " passkey");
    await fill('[role="dialog"] input[name="password"]', password);
    await button("Зарегистрировать", '[role="dialog"]');
    await textIn("main", prefix + " passkey");
    await click(accountMenu);
    await accountItem("Выйти");
    await heading("Вход в Netaro");
    await button("Войти с ключом доступа");
    await heading("Настройки пользователя");
    await button("Выключить WebAuthn");
    await button("Выключить", '[role="dialog"]');
    await heading("Вход в Netaro");
  }


  for (const endpoint of ["map", "clients", "views/routing", "routing/lists", "exits", "exits/direct/history", "events", "operations",
    "views/server", "views/system", "system/diagnostics", "system/tls/web", "sessions", "passkeys", "system/security/status"]) apiSeen(endpoint);
  assert.deepEqual(errors, [], "Browser runtime and CSP errors");
  console.log(`Netaro console: all available sections checked through ${cluster ? "master and gateway" : "the standalone gateway"}.`);
} finally {
  socket.close();
  await fetch(new URL("/json/close/" + tab.id, debuggerURL)).catch(() => undefined);
}
