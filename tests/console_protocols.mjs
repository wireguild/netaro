import assert from "node:assert/strict";

// The isolated gateway has WireGuard only. Substitute capability reports for
// rendering the other editors. Never submit synthetic changes to the agent.
export async function protocolEditors({
  openTab,
  wait,
  evaluate,
  button,
  click,
  accountItem,
  textIn,
  shown,
  size,
  capture,
}) {
  const servers = [
    ["wireguard", "WireGuard"],
    ["awg1.5", "AmneziaWG 1.5", "AmneziaWG"],
    ["awg2.0", "AmneziaWG 2.0", "AmneziaWG"],
    ["awg3.1", "AmneziaWG 3.1", "AmneziaWG"],
    ["openvpn-tcp", "OpenVPN TCP", "OpenVPN"],
    ["openvpn-udp", "OpenVPN UDP", "OpenVPN"],
    ["shadowsocks", "Shadowsocks"],
    ["vless", "VLESS Reality"],
    ["ikev2", "IKEv2"],
  ];
  const exits = [
    ["wg-exit", "WireGuard"],
    ["awg-exit", "AmneziaWG"],
    ["socks5-exit", "SOCKS5"],
    ["warp-exit", "Использовать существующий профиль", "WARP"],
    ["warp-exit", "Зарегистрировать WARP", "WARP"],
  ];
  const refresh = 'header button[aria-label="Обновить данные"]';
  await openTab("server");
  await textIn("main", "Добавить сервер");
  await evaluate(
    (engines) => {
      const original = window.fetch;
      window.restoreGateway = () => {
        window.fetch = original;
        delete window.restoreGateway;
        delete window.testReport;
        delete window.exitSubmission;
      };
      window.testReport = "offline";
      window.fetch = async (url, init) => {
        if (
          new URL(url, location.href).pathname.endsWith(
            "/console/maintenance",
          ) &&
          init?.method === "POST"
        ) {
          window.exitSubmission = [
            init.body.get("action"),
            init.body.get("kind"),
            init.body.get("name"),
            init.body.get("config"),
          ];
          return new Response(null, { status: 204 });
        }
        if (!new URL(url, location.href).pathname.endsWith("/console/state"))
          return original(url, init);
        if (window.testReport === "offline")
          throw new TypeError("Failed to fetch");
        const response = await original(url, init);
        if (!response.ok) return response;
        const list = await response.json();
        list[0].Capabilities = engines.map((Engine) => ({
          Engine,
          Unavailable: window.testReport === "empty" ? "missing" : "",
        }));
        return Response.json(list);
      };
    },
    [...new Set([...servers, ...exits].map(([key]) => key))],
  );
  try {
    await click(refresh);
    await textIn("[data-notice]", "Нет связи с мастером");
    await evaluate(() => {
      window.testReport = "empty";
    });
    await button("Повторить", "main");
    await wait(
      () =>
        !document.querySelector("[data-notice]") &&
        document
          .querySelector("main")
          .textContent.includes("Шлюз ещё не сообщил"),
    );
    await evaluate(() => {
      window.testReport = "all";
    });
    await click(refresh);
    for (const width of [1440, 390]) {
      await size(width);
      for (const [page, list] of [
        ["server", servers],
        ["exits", exits],
      ]) {
        await openTab(page);
        for (const [kind, name, group] of list) {
          await button(
            page === "server" ? "Добавить сервер" : "Добавить выход",
            "main",
          );
          await wait(
            () => !!document.querySelector("[role=menu][data-state=open]"),
          );
          if (group)
            await wait((label) => {
              const b = [...document.querySelectorAll("[role=menuitem]")].find(
                (i) => i.textContent.trim() === label,
              );
              if (!b) return false;
              b.focus();
              b.dispatchEvent(
                new KeyboardEvent("keydown", {
                  bubbles: true,
                  key: "ArrowRight",
                  cancelable: true,
                }),
              );
              return true;
            }, group);
          await accountItem(name);
          await shown('[role="dialog"] input[name="name"]');
          if (width === 1440 && kind === "awg3.1" && capture)
            await capture("server");
          assert.ok(await evaluate(() => {
            const dialog = document.querySelector('[role="dialog"]');
            return !!document.getElementById(dialog.getAttribute("aria-describedby"))?.textContent.trim();
          }), name + " requires a dialog description");
          const fields = await evaluate(() => {
            const d = document.querySelector('[role="dialog"]');
            return [
              ...d.querySelectorAll("input,textarea,[role=combobox]"),
            ].map((i) => i.getAttribute("name"));
          });
          const imported = page === "exits" && name !== "Зарегистрировать WARP";
          if (imported) {
            assert.ok(
              fields.includes("config_file") && fields.includes("config"),
            );
            assert.ok(!fields.includes("password"));
          }
          const registration = name === "Зарегистрировать WARP";
          assert.equal(
            fields.includes("address"),
            !imported && !["vless", "shadowsocks"].includes(kind),
            name,
          );
          assert.equal(
            fields.includes("endpoint"),
            !registration && !imported,
            name,
          );
          assert.equal(
            fields.includes("port"),
            !imported && !["ikev2", "socks5-exit"].includes(kind),
            name,
          );
          assert.equal(
            fields.includes("public"),
            page === "exits" &&
              kind !== "socks5-exit" &&
              !registration &&
              !imported,
            name,
          );
          assert.equal(fields.includes("sni"), kind === "vless", name);
          assert.equal(
            fields.includes("preset"),
            page === "server" && kind.startsWith("awg"),
            name,
          );
          assert.equal(fields.includes("id"), false, name);
          if (page === "server") {
            const values = await evaluate(() => {
              const dialog = document.querySelector('[role="dialog"]');
              const value = (key) =>
                dialog.querySelector(`input[name="${key}"]`)?.value;
              return [value("endpoint"), value("address"), value("address6")];
            });
            assert.ok(values[0], name);
            if (!["vless", "shadowsocks"].includes(kind)) {
              assert.match(values[1], /^\d+\.\d+\.\d+\.1\/24$/, name);
              assert.match(values[2], /^fd[0-9a-f:]+::1\/64$/, name);
            }
          }
          if (registration) {
            // Registration suggests an unused name. Exercise the empty field explicitly.
            const suggested = await evaluate(() => {
              const input = document.querySelector('[role="dialog"] input[name="name"]');
              const value = input.value;
              input.value = "";
              return value;
            });
            assert.match(suggested, /^warp(?:-\d+)?$/);
          }
          // Required fields must prevent the operation before it reaches the master.
          assert.ok(
            await evaluate(
              () =>
                !!document.querySelector(
                  '[role="dialog"] input[name="name"]:invalid',
                ),
            ),
            name,
          );
          await button(
            imported ? "Добавить выход" : registration ? name : "Применить",
            '[role="dialog"]',
          );
          await wait(
            () =>
              !!document.querySelector(
                '[role="dialog"] input[name="name"][aria-invalid=true]',
              ),
          );
          if (imported) {
            const profile =
              kind === "socks5-exit"
                ? "socks5://user:pass@192.0.2.1:1080"
                : kind === "awg-exit"
                  ? "vpn://AAAB_test-credential"
                  : "[Interface]\nPrivateKey = test+value=\n[Peer]\nEndpoint = 192.0.2.1:51820";
            await evaluate(
              ({ profile, width }) => {
                delete window.exitSubmission;
                const field = (key) =>
                  document.querySelector(
                    '[role="dialog"] [name="' + key + '"]',
                  );
                field("name").value = "Exit test";
                if (width === 390) {
                  field("config").value = profile;
                } else {
                  const transfer = new DataTransfer();
                  transfer.items.add(new File([profile], "client.conf"));
                  field("config_file").files = transfer.files;
                }
              },
              { profile, width },
            );
            await button("Добавить выход", '[role="dialog"]');
            await wait(() => !!window.exitSubmission);
            assert.deepEqual(await evaluate(() => window.exitSubmission), [
              kind === "awg-exit" ? "import-awg" : "import-exit",
              kind,
              "Exit test",
              profile,
            ]);
          } else {
            await button("Отмена", '[role="dialog"]');
          }
          await wait(
            () => !document.querySelector('[role="dialog"],[role="menu"]'),
          );
        }
      }
    }
    console.log(
      "Offline, retry, unavailable engines and 14 protocol forms at two widths PASS",
    );
  } finally {
    await size(1440);
    await evaluate(() => window.restoreGateway());
    await click(refresh);
  }
}
