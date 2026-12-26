import assert from "node:assert/strict";

import { readFileSync, writeFileSync } from "node:fs";

import { send, evaluate, wait, socket, errors } from "./console_cdp.mjs";

function install() {
  localStorage.setItem("awgr.lang", "ru");
  localStorage.setItem("netaro-clock", "h12");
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
    if (p === "/console/traffic" || p === "/console/maintenance") return [];
    if (p === "/console/state")
      return [
        {
          ID: gateway.id,
          Name: gateway.name,
          Items: [
            ...["profile-one", "profile-two"].map((ID, i) => ({
              ID,
              Kind: "profile",
              Address: "10.77.0." + (i + 2),
              Address6: "fd77::" + (i + 2),
              Generation: 1,
              Policy: "test-policy",
            })),
            {
              Kind: "policy",
              ID: "test-policy",
              ...(!sessionStorage.noDNS && {
                DNSHTTPS: true,
                DNS: "9.9.9.9",
                DNSTLSName: "dns.quad9.net",
                DNSFallback: "149.112.112.112",
                DNSFallbackTLSName: "dns.quad9.net",
              }),
            },
          ],
          Report: {},
          Summary: { Firewall: {
            Current: { Enabled: true, Rules: [] },
            Events: [{ At: 1790001000, Kind: "ssh_ban", IP: "192.0.2.19" }],
          } },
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
  const failed = new Set();
  window.fetch = async (p, init) => {
    if (new URL(p, location.href).pathname === "/console/events" &&
        location.hash === "#/server/security-log")
      return new Response(null, { status: 503 });
    if (new URL(p, location.href).pathname === "/console/access")
      return document.querySelector("#access-Minutes")
        ? new Response(null, { status: 503 })
        : Response.json({ policy: { Revision: 1, Minutes: 60 } });
    if (new URL(p, location.href).pathname === "/console/templates")
      return document.querySelector("[data-protection-rule]")
        ? new Response(null, { status: 503 })
        : Response.json([{
            ID: sessionStorage.templateID || "first",
            Name: sessionStorage.templateName || "first",
            Revision: Number(sessionStorage.templateRevision || 1),
            Policy: { Enabled: !sessionStorage.templateID || !!sessionStorage.templateRevision, Rules: [] },
          }]);
    if (
      new URL(p, location.href).pathname === "/console/lists" &&
      init?.body?.get("action") === "country"
    )
      return Response.json("192.0.2.0/24");
    if (
      new URL(p, location.href).pathname === "/console/security" &&
      init?.method === "POST"
    ) {
      const action = init.body.get("action");
      if (!failed.has(action)) {
        failed.add(action);
        return new Response(null, { status: 503 });
      }
      if (action === "terminate-others") sessions.splice(1);
      if (action === "terminate") {
        const index = sessions.findIndex((s) => s.ID === init.body.get("id"));
        if (index > 0) sessions.splice(index, 1);
      }
      return new Response(null, { status: 204 });
    }
    return Response.json(data(p));
  };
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
        if (version === "new" && route === "cluster/security-log") {
          // admin.denied also covers a rejected TOTP after a valid password.
          assert.doesNotMatch(v.content, /Ошибка проверки пароля/);
          assert.match(v.content, /Ошибка аутентификации/);
        }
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
    if (version === "new") {
      const searchIPv6 = (selector) => {
        const field = document.querySelector(selector);
        Object.getOwnPropertyDescriptor(
          HTMLInputElement.prototype,
          "value",
        ).set.call(field, "fd77::3");
        field.dispatchEvent(new Event("input", { bubbles: true }));
      };
      await evaluate(() => (location.hash = "/traffic"));
      await wait(() => !!document.querySelector('[aria-label="Источник трафика"]'));
      await evaluate(() =>
        [...document.querySelectorAll('[aria-label="Источник трафика"] button')]
          .find((el) => el.textContent.includes("Профили")).click(),
      );
      await wait(() => !!document.querySelector('button[aria-label="Ресурс · profile-one"]'));
      await evaluate(() => document.querySelector('button[aria-label="Ресурс · profile-one"]').click());
      await wait(() => document.querySelectorAll("[cmdk-item]").length === 2);
      await evaluate(searchIPv6, "[cmdk-input]");
      await wait(() => document.querySelectorAll("[cmdk-item]").length < 2);
      assert.match(
        await evaluate(() => document.querySelector("[cmdk-item]")?.textContent ?? ""),
        /profile-two/,
      );
      await evaluate(() => document.querySelector("[cmdk-item]").click());
      await evaluate(() => (location.hash = "/overview"));
      await wait(() => document.querySelectorAll('[data-map-node="client"]').length === 2);
      await evaluate(searchIPv6, 'input[placeholder="Клиент или IP"]');
      await wait(() => document.querySelectorAll('[data-map-node="client"]').length < 2);
      assert.match(
        await evaluate(() => document.querySelector('[data-map-node="client"]')?.dataset.preview ?? ""),
        /profile-two/,
      );
      await evaluate(() => (location.hash = "/profiles/profile-one"));
      const graphProfile = () =>
        document.querySelector('select[aria-label="Профиль"]')?.value;
      await wait(() =>
        document.querySelector('select[aria-label="Профиль"]')?.value === "profile-one",
      );
      await evaluate(() => (location.hash = "/profiles/profile-two"));
      await wait(() =>
        [...document.querySelectorAll('[data-slot="card-title"]')].some(
          (el) => el.textContent === "profile-two",
        ),
      );
      assert.equal(await evaluate(graphProfile), "profile-two");
      await evaluate(() => (location.hash = "/account/sessions"));
      await wait(() =>
        document.querySelector("main")?.innerText.includes("Завершить другие сессии"),
      );
      const terminate = (label) =>
        [...document.querySelectorAll("main button")]
          .find((button) => button.textContent === label)
          .click();
      for (const [label, remaining] of [
        ["Завершить сессию", 2],
        ["Завершить другие сессии", 1],
      ]) {
        await evaluate(terminate, label);
        await wait(() => !!document.querySelector("main [data-notice]"));
        await evaluate(terminate, label);
        await wait(
          (n) =>
            document.querySelector("main").innerText.match(/IP-адрес/g)
              ?.length === n,
          remaining,
        );
        assert.equal(
          await evaluate(() => !!document.querySelector("main [data-notice]")),
          false,
          label,
        );
      }

      await evaluate(() => (location.hash = "/server/security-log"));
      await wait(() => document.querySelector("main").innerText.includes("192.0.2.19"));
      assert.equal(
        await evaluate(() => document.querySelector("main time").textContent),
        await evaluate(() => new Date("2026-09-21T14:30:00Z").toLocaleString("ru", {
          timeZone: "UTC", hourCycle: "h12",
        })),
        "Gateway journal must respect the selected clock format",
      );
      assert.equal(
        await evaluate(() => !!document.querySelector("main [data-notice]")),
        false,
        "An unavailable cluster audit log must not mark gateway events as failed",
      );

      const clickButton = async (label) => {
        await wait((text) => {
          const button = [...document.querySelectorAll("button")].find(
            (b) => b.textContent.trim() === text,
          );
          if (!button) return false;
          button.click();
          return true;
        }, label);
      };
      await evaluate(() => (location.hash = "/cluster/templates"));
      await wait(() => document.querySelector('main select[aria-label="Имя шаблона"]')?.value === "first");
      const selectGateway = () => document.querySelector('main [role="checkbox"][aria-label="Test gateway"]').click();
      await evaluate(selectGateway);
      const canApply = () => [...document.querySelectorAll("main button")]
        .some((b) => b.textContent.trim() === "Применить изменения" && !b.disabled);
      await wait(canApply);
      await evaluate(() => {
        sessionStorage.templateName = sessionStorage.templateID = "replacement";
      });
      await clickButton("Обновить данные");
      await wait(() => document.querySelector('main select[aria-label="Имя шаблона"]')?.value === "replacement");
      assert.equal(await evaluate(canApply), false, "Replacement template must require a new gateway selection");
      await evaluate(selectGateway);
      await wait(canApply);
      await evaluate(() => {
        sessionStorage.templateName = "edited";
        sessionStorage.templateRevision = "2";
      });
      await clickButton("Обновить данные");
      await wait(() => document.querySelector('main select[aria-label="Имя шаблона"]')?.selectedOptions[0]?.text === "edited");
      assert.equal(await evaluate(canApply), false, "Changed template must require a new gateway selection");
      await clickButton("Создать шаблон");
      await clickButton("Добавить правило");
      await wait(() => !!document.querySelector("[data-protection-rule]"));
      await wait(() => !!document.querySelector("main [data-notice]"));
      assert.equal(
        await evaluate(
          () => document.querySelectorAll("[data-protection-rule]").length,
        ),
        1,
        "A failed template refresh must preserve the draft rule",
      );
      await evaluate(() => (location.hash = "/cluster/security"));
      await wait(() => !!document.querySelector("#access-Minutes"));
      await evaluate(() => {
        const field = document.querySelector("#access-Minutes");
        Object.getOwnPropertyDescriptor(
          HTMLInputElement.prototype,
          "value",
        ).set.call(field, "90");
        field.dispatchEvent(new Event("input", { bubbles: true }));
      });
      await wait(() => !!document.querySelector("main [data-notice]"));
      assert.equal(
        await evaluate(() => document.querySelector("#access-Minutes")?.value),
        "90",
        "A failed policy refresh must preserve the session length draft",
      );
      assert.ok(
        await evaluate(() => document.querySelector("#access-Minutes").matches(":disabled")),
      );

      const countryPreview = async () => {
        for (const label of [
          "Готовые сценарии",
          "Применить правила страны",
          "Проверить",
        ])
          await clickButton(label);
        const preview = await wait(
          () => document.querySelector('[role="dialog"] pre')?.textContent,
        );
        return JSON.parse(preview.slice(preview.indexOf("{")));
      };
      await evaluate(() => (location.hash = "/routing/catalog"));
      const policy = await countryPreview();
      assert.equal(policy.Rules[0].Destination, "192.0.2.0/24");
      assert.equal(policy.DNSFallback, "149.112.112.112");
      assert.equal(policy.DNSFallbackTLSName, "dns.quad9.net");
      await evaluate(() => (sessionStorage.noDNS = "1"));
      await send("Page.reload");
      await wait(() => !document.querySelector('[role="dialog"]'));
      const plain = await countryPreview();
      assert.equal(plain.DNS, "77.88.8.8");
      assert.equal(plain.DNSFallback, "77.88.8.1");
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
