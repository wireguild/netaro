import assert from "node:assert/strict";

import { readFileSync, writeFileSync } from "node:fs";

const debuggerURL = new URL(
  "http://127.0.0.1:" + Number(process.env.NETARO_TEST_BROWSER) + "/",
);

const tab = await fetch(new URL("/json/new?about:blank", debuggerURL), {
  method: "PUT",
}).then((response) => response.json());
const socket = new WebSocket(tab.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  socket.addEventListener("open", resolve, { once: true });
  socket.addEventListener("error", reject, { once: true });
});
const commands = new Map();
socket.addEventListener("close", () => {
  for (const command of commands.values())
    command.reject(new Error("Chrome disconnected"));
  commands.clear();
});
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
    if (response.status >= 400)
      responses.push({ path: url.pathname, status: response.status });
  }
  if (method === "Runtime.exceptionThrown")
    errors.push(
      params.exceptionDetails.exception?.description ||
        params.exceptionDetails.text,
    );
  if (
    method === "Audits.issueAdded" &&
    params.issue.code === "ContentSecurityPolicyIssue"
  )
    errors.push(params.issue.code);
});

function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    commands.set(++sequence, { resolve, reject });
    socket.send(JSON.stringify({ id: sequence, method, params }));
  });
}
async function evaluate(fn, ...args) {
  const result = await send("Runtime.evaluate", {
    expression: `(${fn})(...${JSON.stringify(args)})`,
    returnByValue: true,
    awaitPromise: true,
  });
  if (result.exceptionDetails)
    throw new Error(
      result.exceptionDetails.exception?.description ||
        result.exceptionDetails.text,
    );
  return result.result.value;
}
async function wait(fn, ...args) {
  const due = Date.now() + 16_000;
  do {
    const value = await evaluate(fn, ...args);
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 125));
  } while (Date.now() < due);
  const notices = await evaluate(() =>
    [
      ...document.querySelectorAll(
        '[data-notice],[role="dialog"] [role="alert"]',
      ),
    ].map((node) => node.textContent),
  );
  throw new Error(
    `Timed out: ${fn}. Arguments: ${JSON.stringify(args.slice(0, 1))}. Notices: ${JSON.stringify(notices)}. Latest HTTP: ${JSON.stringify(responses.slice(-10))}`,
  );
}

function install() {
  localStorage.setItem("awgr.lang", "ru");
  const gateway = {
    id: "a".repeat(64),
    name: "Test gateway",
    online: true,
    shape: {},
    clients: [],
    exits: [],
  };
  const audit = [
    "admin.login",
    "admin.denied",
    "admin.access",
    "admin.logout",
    "admin.login",
    "admin.denied",
  ].map((Action, i) => ({
    Seq: 6 - i,
    At: 1790001000 - i * 77,
    Action,
    Target:
      i === 1
        ? "2001:db8:abcd:7654:abcd:4321:1234:abcd"
        : "192.0.2." + (11 + i),
    Gateway: "",
  }));
  const sessions = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/130.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) Version/17.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
  ].map((Client, i) => ({
    Client,
    Current: !i,
    ID: "session" + i,
    Issued: 1790000000 - i * 200,
    Expires: 1790014400 - i * 200,
    IP: i === 1 ? "2001:db8:4321:abcd::3" : "198.51.100." + (i + 1),
  }));
  const providers = [
    ["asn", "IPverse · ASN", "asn"],
    ["asnBackup", "RIPEstat · ASN", "asn"],
    ["blackbook", "Blackbook", "domains"],
    ["cloud", "Google Cloud", "cloud"],
    ["country", "IPverse · Geo IP", "country"],
    ["country4", "IPdeny · IPv4", "country"],
    ["country6", "IPdeny · IPv6", "country"],
    ["countryBackup", "IPverse · Country IP", "country"],
    ["iranIP", "Iran v2ray · GeoIP", "geoip"],
    ["loyalIP", "Loyalsoldier · GeoIP", "geoip"],
    ["phishing", "Phishing Army", "domains"],
    ["runetIP", "Runet Freedom · GeoIP", "geoip"],
    ["runetSite", "Runet Freedom · GeoSite", "geosite"],
  ].map(([key, label, format], i) => {
    const url =
      "https://lists.example.org/" +
      key +
      "/" +
      (i % 3 === 0 ? "long-subscription-path/".repeat(3) : "") +
      (format === "country" ? "{cc}" : format === "asn" ? "{asn}" : "latest") +
      ".dat";
    return { key, label, format, url, default: url, lists: [] };
  });
  const addresses = Object.fromEntries(providers.map((p) => [p.key, p.url]));
  function data(path) {
    const u = new URL(path, location.href),
      p = u.pathname;
    if (p === "/console/state")
      return [
        {
          ID: gateway.id,
          Name: gateway.name,
          Report: {},
          Summary: {},
          Revision: 1,
        },
      ];
    if (p === "/console/security") return { Sessions: sessions };
    if (p === "/console/events") return audit;
    if (p === "/console/lists")
      return u.searchParams.has("providers")
        ? {
            Addresses: addresses,
            Defaults: addresses,
            Revision: 1,
            Network: { Channel: "stable" },
            Preferences: { ListHours: 24 },
          }
        : [];
    if (p.endsWith("/sessions"))
      return {
        items: sessions.map((s) => ({
          id: s.ID,
          current: s.Current,
          userAgent: s.Client,
          ip: s.IP,
          issuedAt: s.Issued,
          expiresAt: s.Expires,
        })),
      };
    if (p.endsWith("/system/security/events"))
      return {
        limit: 512,
        items: audit.map((r) => ({
          id: String(r.Seq),
          at: r.At * 1000,
          kind:
            {
              "admin.login": "panel_login",
              "admin.denied": "login_failed",
              "admin.access": "access_changed",
            }[r.Action] || "logout",
          ip: r.Target,
          rule: r.Action,
        })),
      };
    if (p.endsWith("/events"))
      return {
        count: audit.length,
        items: audit.map((r) => ({
          id: String(r.Seq),
          t: r.At,
          msg: r.Action,
          entity: r.Target,
          level: r.Action === "admin.denied" ? "warn" : "info",
        })),
      };
    if (p.endsWith("/routing/list-sources/configuration"))
      return { items: providers };
    return {
      policy: { Rules: [], Access: {} },
      count: 0,
      items: [],
      routers: [gateway],
    };
  }
  window.fetch = async (p) => Response.json(data(p));
  window.netaroSession = {
    checkSession: async () => true,
    request: window.fetch,
  };
  window.netaroWatchMap = (_, cb) => ({
    open: () => cb.render({ routers: [gateway] }),
    pause() {},
  });
}
import { createServer } from "node:http";
import { mkdirSync } from "node:fs";
const [oldDir, currentDir, out] = process.argv.slice(2);
const routes = [
  "events",
  "cluster/security-log",
  "settings/list-sources",
  "account/sessions",
];
const results = [];
await send("Runtime.enable");
await send("Network.enable");
await send("Audits.enable");
for (const [version, dir] of [
  ["old", oldDir],
  ["new", currentDir],
]) {
  const server = createServer((req, res) => {
    const name =
      req.url === "/" ? "index.html" : req.url.slice("/console/".length);
    if (!/^[a-zA-Z0-9._/-]+$/.test(name) || name.includes(".."))
      return res.writeHead(400).end();
    try {
      const body = readFileSync(dir + "/" + name);
      res.setHeader(
        "Content-Type",
        {
          css: "text/css",
          js: "text/javascript",
          html: "text/html",
          woff2: "font/woff2",
        }[name.split(".").at(-1)] || "image/png",
      );
      res.end(
        name === "index.html"
          ? String(body).replace(
              "<!-- netaro browser scripts -->",
              "<script>(" + install.toString() + ")()</script>",
            )
          : body,
      );
    } catch {
      res.writeHead(404).end();
    }
  });
  try {
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    await send("Emulation.setDeviceMetricsOverride", {
      width: 1440,
      height: 940,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await send("Page.navigate", {
      url: "http://127.0.0.1:" + server.address().port + "/#/events",
    });
    await wait(() => !!document.querySelector("#main"));
    const pages = {};
    for (const width of [1440, 390]) {
      const path = out + "/" + version + width;
      mkdirSync(path, { recursive: true });
      await send("Emulation.setDeviceMetricsOverride", {
        width,
        height: width === 390 ? 850 : 940,
        deviceScaleFactor: 1,
        mobile: width === 390,
      });
      for (const route of routes) {
        await evaluate((r) => (location.hash = "/" + r), route);
        await wait(
          (r) =>
            document.querySelector("#main")?.dataset.page === r.split("/")[0],
          route,
        );
        await evaluate(async () => {
          await document.fonts.ready;
        });
        await new Promise((r) => setTimeout(r, 370));
        const v = await evaluate(() => {
          const main = document.querySelector("#main");
          const rect = (el) => {
            if (!el) return null;
            const { x, y, width, height } = el.getBoundingClientRect();
            return [x, y, width, height].map(Math.round);
          };
          const card = main.querySelector("[data-slot=card]");
          const all = (s) =>
            [...card.querySelectorAll(s)]
              .filter((e) => e.getClientRects().length)
              .map((e) => [e.innerText, rect(e)]);
          const lines = [];
          const walker = document.createTreeWalker(card, NodeFilter.SHOW_TEXT);
          for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            if (
              !node.textContent.trim() ||
              node.parentElement.closest("svg, .sr-only")
            )
              continue;
            const range = document.createRange();
            range.selectNodeContents(node);
            if (range.getClientRects().length)
              lines.push([node.textContent.trim(), rect(range)]);
          }
          return {
            lines,
            content: card.innerText,
            title: rect(main.querySelector("h1")),
            tabs: [...main.querySelectorAll("[role=tab]")].map(
              (e) => e.textContent,
            ),
            card: rect(card),
            table: rect(card.querySelector("table")),
            rows: all("tbody tr,[role=listitem],[data-slot=item]"),
            overflow: document.documentElement.scrollWidth > innerWidth,
          };
        });
        const required =
          route === "settings/list-sources"
            ? 13
            : route === "account/sessions"
              ? 3
              : 6;
        const count = v.content.match(
          route === "settings/list-sources"
            ? /https:\/\/lists\.example\.org\//g
            : route === "account/sessions"
              ? /IP-адрес/g
              : /admin\.(login|denied|access|logout)/g,
        )?.length;
        assert.equal(
          count,
          required,
          version + " " + width + " " + route + " fixture count",
        );
        const file = path + "/" + route.replaceAll("/", "-");
        writeFileSync(file + ".json", JSON.stringify(v));
        writeFileSync(
          file + ".png",
          Buffer.from((await send("Page.captureScreenshot")).data, "base64"),
        );
        console.log(
          version,
          width,
          route,
          v.card,
          v.rows.length,
          v.content.slice(0, 70),
        );
        pages[width + route] = v;
      }
    }
    results.push(pages);
  } finally {
    server.close();
  }
}
socket.close();
assert.deepEqual(errors, []);
for (const [key, original] of Object.entries(results[0])) {
  const actual = results[1][key];
  assert.equal(actual.overflow, false);
  assert.deepEqual(actual, original, key);
}
