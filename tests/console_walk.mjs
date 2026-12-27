import assert from "node:assert/strict";

export async function checkHiddenSelection({fill, textIn, button}) {
  const input = 'main input[placeholder="Имя, устройство или IP"]';
  const warning = "Скрыто фильтрами, но будет изменено: 1";
  await fill(input, "missing-selected-profile");
  await textIn("main", warning);
  await button("Сменить политику (1)", "main");
  await textIn('[role="dialog"]', warning);
  await textIn('[role="dialog"] [name="policy"]', "По умолчанию");
}

export async function walk({
  size,
  openTab,
  wait,
  evaluate,
  button,
  fill,
  accountItem,
  textIn,
  send,
  prefix,
}) {
  const dialog = '[role="dialog"]';
  const settle = () =>
    evaluate(
      () =>
        new Promise((resolve) =>
          requestAnimationFrame(() =>
            requestAnimationFrame(() => resolve(true)),
          ),
        ),
    );
  const escape = async ({ discard = false } = {}) => {
    for (const type of ["keyDown", "keyUp"])
      await send("Input.dispatchKeyEvent", {
        type,
        key: "Escape",
        code: "Escape",
        windowsVirtualKeyCode: 27,
      });
    if (discard) {
      await textIn('[role="alertdialog"]', "Закрыть без сохранения изменений?");
      await button("Закрыть без сохранения", '[role="alertdialog"]');
    }
    await wait(() => !document.querySelector('[role="dialog"],[role="alertdialog"],[role="menu"]'));
  };
  await openTab("exits");
  await button("Добавить выход", "main");
  await accountItem("WireGuard");
  await fill(dialog + ' input[name="name"]', prefix + "_exit");
  await fill(
    dialog + ' textarea[name="config"]',
    [
      "[Interface]",
      "PrivateKey = " +
        btoa(
          String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))),
        ),
      "Address = 10.78.0.1/32",
      "ListenPort = 51115",
      "[Peer]",
      "PublicKey = hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=",
      "Endpoint = 198.18.5.4:1080",
      "AllowedIPs = 0.0.0.0/0",
    ].join("\n"),
  );
  await button("Добавить выход", dialog);
  await textIn("main", prefix + "_exit");
  await wait(() => !document.querySelector('[role="dialog"]'));
  await openTab("cluster/api");
  const keyName = prefix.padEnd(64, "W");
  await button("Создать ключ API", "main");
  await fill(dialog + ' input[name="name"]', keyName);
  await fill(dialog + ' input[name="days"]', "366");
  await button("Создать", dialog);
  assert.ok(
    await evaluate(
      () =>
        !!document.querySelector('[role="dialog"] input[name="days"]:invalid'),
    ),
  );
  await fill(dialog + ' input[name="days"]', "1");
  await button("Создать", dialog);
  await wait(
    () =>
      !!document.querySelector('[role="dialog"] input[aria-label="Bearer"]')
        ?.value,
  );
  await button("Закрыть", dialog);
  await textIn("main", keyName);
  await openTab("overview");
  await textIn('[data-map-node="client"]', prefix + "_client");
  await wait(
    (name) =>
      [...document.querySelectorAll('[data-map-node="exit"]')].some((b) =>
        b.textContent.includes(name),
      ),
    prefix + "_exit",
  );
  await fill('input[placeholder="Клиент или IP"]', prefix + "_phone");
  await textIn('[data-map-node="client"]', prefix + "_client");
  await fill('input[placeholder="Клиент или IP"]', "");
  for (const name of [
    "Увеличить карту",
    "Уменьшить карту",
    "Сбросить масштаб",
    "Поиск и действия",
  ]) {
    await wait((name) => {
      const b = [...document.querySelectorAll("main button")].find(
        (b) => b.ariaLabel === name || b.textContent.startsWith(name),
      );
      if (!b) return false;
      b.click();
      return true;
    }, name);
  }
  await fill("[cmdk-input]", prefix + "_wg");
  await wait((name) => {
    const b = [...document.querySelectorAll("[cmdk-item]")].find((b) =>
      b.textContent.includes(name),
    );
    if (!b) return false;
    b.click();
    return true;
  }, prefix + "_wg");
  await textIn("[data-resource-page] h1", prefix + "_wg");
  await wait(() => location.hash.startsWith("#/server/network/"));
  await openTab("settings/notifications");
  await button("Привязать Telegram", "main");
  await fill(dialog + ' input[name="id"]', "321098765");
  await button("Привязать Telegram", dialog);
  await textIn("main", "321098765");
  await fill('input[placeholder="Найти чат"]', "no-such-chat");
  await wait(
    () => !document.querySelector("main").textContent.includes("321098765"),
  );
  await fill('input[placeholder="Найти чат"]', prefix);
  await button("Отвязать Telegram", "main");
  await textIn(dialog, "321098765");
  await button("Отвязать Telegram", dialog);
  await wait(
    () =>
      !document.querySelector('[role="dialog"],input[placeholder="Найти чат"]'),
  );
  console.log("Telegram local binding, filter and removal PASS");
  const links = [
    ["overview", "Все профили", "profiles"],
    ["overview", "Все выходы", "exits"],
    ["overview", "Настройки сервера", "server"],
    ["server", "Доступ по IP", "server/protection"],
    ["routing/addresses", "Доступ по IP", "server/protection"],
    ["routing", "Проверить маршрут", "routing/trace"],
    ["routing", "Из каталога", "routing/catalog"],
    ["routing/lists", "Автообновление", "routing/sources"],
    ["routing/sources", "Адреса загрузки", "settings/list-sources"],
    ["cluster/templates", "Управлять списками сетей", "routing/lists"],
    ["cluster/maintenance", "Копирование и восстановление", "settings/backup"],
    ["settings", "Открыть трафик", "traffic"],
    ["settings", "Журнал операций", "events/operations"],
    ["settings/backup", "Журнал заданий", "events/operations"],
    ["settings/notifications", "Копии в Telegram", "settings/backup"],
  ];
  for (const [from, label, to] of links) {
    await openTab(from);
    await settle();
    await button(label, "main");
    await wait(
      (to) =>
        location.hash === "#/" + to &&
        document.querySelector("#main")?.dataset.page === to.split("/")[0],
      to,
    );
  }
  console.log("Contextual navigation PASS", links.length);
  const routes = {
    overview: "",
    nodes: "",
    users: "",
    devices: "",
    profiles: "",
    exits: "",
    traffic: "",
    resources: "",
    server: "dns engine protection security-log",
    routing: "clients lists catalog sources addresses trace",
    events: "operations",
    cluster: "security tls api templates maintenance security-log history",
    settings: "list-sources backup notifications diagnostics compatibility",
    account: "access sessions",
  };
  const forms = {
    nodes: ["Пригласить шлюз"],
    users: ["Добавить пользователя", "Добавить устройство"],
    profiles: ["Выдать профиль"],
    "cluster/history": ["Настроить хранение"],
    "account/access": ["Выключить WebAuthn", "Добавить ключ"],
    "settings/list-sources": ["Своя подписка", "Изменить адрес"],
    "routing/clients": ["Сменить политику"],
    "routing/addresses": ["Изменить адрес подключения", "Изменить исходящий IP"],
    "routing/catalog": ["Своя подписка"],
    "routing/sources": ["Своя подписка"],
    "server/dns": ["Расширенные настройки DNS"],
    "routing/lists": [
      "Добавить список",
      "Состав списка",
      "История версий",
      "Изменить список",
      "Удалить",
      "Добавить правила",
    ],
    cluster: ["Изменить адрес", "Изменить DNS мастера"],
    "cluster/security": ["Сохранить правила входа"],
    "cluster/tls": ["Загрузить сертификат", "Выпустить сертификат"],
    "cluster/maintenance": ["Настроить обновления"],
    "settings/backup": ["Скачать копию мастера", "Восстановить из файла"],
    "settings/notifications": ["Настроить Telegram"],
    "settings/diagnostics": [
      "Ввести показания",
      "Настроить остановку",
      "Применить правила",
      "Скачать архив",
    ],
  };
  const problems = [];
  let pages = 0,
    dialogs = 0;
  for (const width of [1440, 768, 390]) {
    await size(width);
    for (const [page, tabs] of Object.entries(routes)) {
      for (const tab of ["", ...tabs.split(" ").filter(Boolean)]) {
        const path = page + (tab ? "/" + tab : "");
        await openTab(path);
        await settle();
        if (path === "traffic") assert.equal(await evaluate(() => document.querySelector("main").innerText.includes("Настроить хранение")), false);
        if (path === "cluster/maintenance") await textIn("main", "Обновить данные");
        if (path === "cluster/api") await textIn("main", keyName);
        if (path === "users") await textIn("main", prefix + "_phone");
        if (path === "routing/lists") await textIn("main", prefix + "_list");
        if (path === "server") await textIn("main", prefix + "_wg");
        if (path === "events") {
          await textIn("main", prefix + "_client");
          if (width === 390) {
            const counts = await evaluate(() =>
              [...document.querySelectorAll("main [data-table-panel] dl")].map((card) => {
                const time = card.querySelector("dd code")?.innerText;
                return time ? card.innerText.split(time).length - 1 : 0;
              })
            );
            assert.ok(counts.length > 0 && counts.every((count) => count === 1),
              "Each mobile event card must show its timestamp once");
          }
        }
        if (path === "settings/compatibility") {
          await textIn("main", "Часть функций недоступна");
          await textIn("main", "Нужна служба systemd с поддержкой отката");
          await textIn("main", "Удалённое обновление агента");
          const { catalog, rows, missing } = await evaluate(async () => {
            const [gateway] = await (await window.netaroSession.request("/console/state")).json();
            const features = [...document.querySelectorAll("main [data-feature]")];
            return {
              catalog: gateway.FeatureCatalog,
              rows: features.map((row) => row.dataset.feature),
              missing: features.filter((row) => !row.querySelector(".text-emerald-600"))
                .map((row) => row.dataset.feature),
            };
          });
          assert.deepEqual(rows.sort(), catalog.sort());
          // The disposable gateway has no systemd service for staged updates.
          assert.deepEqual(missing, ["agent-pull-v1"]);
        }
        if (path === "server/dns") {
          for (const [name, key] of [
            ["DNS через Netaro", "dnsredirect"],
            ["Использовать резервный DNS", "fallback"],
            ["Только адреса из доменов", "requiredomain"],
            ["Записывать историю DNS", "dnshistory"],
          ]) {
            const before = await evaluate((label) => {
              const input = document.querySelector(
                'main input[aria-label="' + label + '"]',
              );
              const checked = input.checked;
              input.click();
              return checked;
            }, name);
            await wait(
              (key, value) =>
                document.querySelector(
                  '[role="dialog"] input[name="' + key + '"]',
                )?.checked === value,
              key,
              !before,
            );
            await escape();
            assert.equal(
              await evaluate(
                (label) =>
                  document.querySelector(
                    'main input[aria-label="' + label + '"]',
                  ).checked,
                name,
              ),
              before,
            );
            dialogs++;
          }
        }
        if (path === "routing") {
          assert.equal(
            await evaluate(() =>
              [...document.querySelectorAll("main button")].some((b) =>
                ["Создать политику", "Изменить политику"].includes(
                  b.textContent.trim(),
                ),
              ),
            ),
            false,
          );
          await button("Добавить правило", "main");
          await wait(
            () =>
              !!document.querySelector(
                '[data-rule-editor] input[name="ruleName"]',
              ),
          );
          await button("Лимиты", "[data-rule-editor]");
          await settle();
          assert.equal(
            await evaluate(() => {
              const form = document.querySelector("[data-rule-editor]");
              return (
                !document.querySelector('[role="dialog"]') &&
                form.scrollWidth <= form.clientWidth + 1 &&
                !!form.querySelector('input[name="monthly"]').getClientRects()
                  .length
              );
            }),
            true,
            "inline form at " + width,
          );
          await button("Отмена", "[data-rule-editor]");
          await wait(() => !document.querySelector("[data-rule-editor]"));
        }
        for (const label of forms[path] ?? []) {
          await button(label, "main");
          await wait(
            () => !!document.querySelector('[role="dialog"] h2')?.textContent,
          );
          await settle();
          if (path === "routing/addresses") {
            const field = '[role="dialog"] input[name="address"]';
            assert.equal(await evaluate((selector) => {
              const input = document.querySelector(selector);
              return input.required && !input.disabled;
            }, field), true);
            await evaluate(() => document.querySelector(
              '[role="dialog"] [id$="-useDefault"]',
            ).click());
            await wait((selector) => document.querySelector(selector).disabled, field);
          }
          const issues = await evaluate(() => {
            const d = document.querySelector('[role="dialog"]');
            return [...d.querySelectorAll("label[for]")]
              .filter((l) => !l.control && !document.getElementById(l.htmlFor))
              .map((l) => l.textContent);
          });
          if (issues.length) problems.push([width, path, label, issues]);
          dialogs++;
          const discard = path === "routing/addresses" && await evaluate(() =>
            !!document.querySelector('[role="dialog"] [id$="-useDefault"][aria-checked="true"]'),
          );
          await escape({ discard });
        }
        const state = await evaluate(() => {
          const main = document.querySelector("main");
          const buttons = [...main.querySelectorAll("button")].filter(
            (b) => b.getClientRects().length,
          );
          return {
            title: main.querySelector("h1")?.textContent,
            panel: main
              .querySelector('[id*="-content-"][data-state="active"]')
              ?.id?.split("content-")
              .pop(),
            overflow: document.documentElement.scrollWidth - innerWidth,
            buttons: buttons.length,
            empty: buttons
              .filter(
                (b) =>
                  !(
                    b.textContent.trim() ||
                    b.ariaLabel ||
                    b.title ||
                    b.getAttribute("aria-labelledby")
                  ),
              )
              .map((b) => b.outerHTML.slice(0, 95)),
          };
        });
        const nested = {
          catalog: "Каталог",
          sources: "Источники",
          lists: "Списки",
        }[tab];
        if (nested)
          await wait(
            (label) =>
              [
                ...document.querySelectorAll("main button[aria-pressed=true]"),
              ].some((b) => b.textContent === label),
            nested,
          );
        if (path === "nodes") {
          await wait(() => {
            const report = document.querySelector("main [data-table-panel] time");
            if (!report) return false;
            report.click();
            return true;
          });
          const panel = '[data-resource-page]';
          await textIn(panel, prefix + "_wg");
          await textIn(panel, "10.77.0.1/24");
          assert.ok(await evaluate(() => location.hash.startsWith("#/nodes/")));
          assert.ok(await evaluate((selector) => {
            const page = document.querySelector(selector);
            return page.scrollWidth <= page.clientWidth;
          }, panel));
          await button("Шлюзы", panel);
        }
        if (path === "profiles" || path === "exits") {
          const client = path === "profiles";
          const name = prefix + (client ? "_client" : "_exit");
          const input = client
            ? 'main input[placeholder="Имя, устройство или IP"]'
            : 'main input[placeholder="Поиск выхода"]';
          const searchable = client || await evaluate(() =>
            document.querySelectorAll("main [data-table-panel] [data-row-primary]").length > 1,
          );
          if (searchable) {
            await fill(input, "no-such-resource");
            await textIn("main", "Ничего не найдено");
          }
          if (client) {
            await fill(input, "wireguard");
            await textIn("main", name);
            await fill(input, "no-such-resource");
            await textIn("main", "Ничего не найдено");
            const gatewayName = await evaluate(
              () => document.querySelector('header [data-slot="breadcrumb-item"]')?.textContent,
            );
            assert.ok(gatewayName);
            await fill(input, gatewayName);
            await textIn("main", name);
          }
          if (searchable) await fill(input, name);
          await button(client ? "Фильтры" : "Все состояния", "main");
          await accountItem("Остановлен");
          await button("Сбросить фильтры", "main");
          await wait(
            (s, visible) => visible ? document.querySelector(s)?.value === "" : !document.querySelector(s),
            input, searchable,
          );
          if (client) {
            await button(name, "main");
            await textIn("main", "Применено");
          } else {
            await evaluate(() => {
              const address = [...document.querySelectorAll("main [data-table-panel] code")]
                .find((el) => el.textContent === "198.18.5.4:1080");
              address.click();
            });
            await textIn('[data-resource-page]', "Применена · v1");
            await wait(() => location.hash.startsWith("#/exits/"));
            await button("Выходы", "[data-resource-page]");
            await wait(() => location.hash === "#/exits");
          }
          assert.ok(
            await evaluate(
              () => document.documentElement.scrollWidth <= innerWidth,
            ),
          );
          if (client) await button("Профили", "main");
          await textIn("main", name);
        }
        if (path === "profiles") {
          const check = () =>
            wait(() => {
              const b = [
                ...document.querySelectorAll('main [role="checkbox"]'),
              ].find((b) => b.getClientRects().length);
              if (!b) return false;
              b.click();
              return true;
            });
          await check();
          await checkHiddenSelection({fill, textIn, button});
          await escape();
          await fill('main input[placeholder="Имя, устройство или IP"]', "");
          await check();
        }
        console.log(width, path, state.buttons);
        if (
          !state.title ||
          state.empty.length ||
          state.overflow > 1 ||
          (tab && state.panel !== (nested ? "lists" : tab))
        )
          problems.push([width, path, state]);
        pages++;
        if (
          width !== 1440 ||
          tab ||
          !["users", "profiles", "exits", "server", "nodes"].includes(page)
        )
          continue;
        const menu = () => rowMenu(wait);
        assert.ok(await menu(), path);
        const labels = await wait(() => {
          const items = [
            ...document.querySelectorAll(
              '[role="menuitem"]:not([data-disabled])',
            ),
          ].map((i) => i.textContent.trim());
          return items.length && items;
        });
        console.log(page, labels.join(", "));
        await escape();
        for (const label of labels) {
          if (label === "Измерить задержку") {
            await menu();
            await accountItem(label);
            await wait(async () => {
              const [g] = await (
                await window.netaroSession.request("/console/state")
              ).json();
              return g.Jobs.some(
                (j) =>
                  j.Kind === "probe" &&
                  g.Items.some(
                    (i) => i.ID === j.Target && i.Kind === "profile",
                  ),
              );
            });
            continue;
          }
          await menu();
          await accountItem(label);
          await settle();
          if (page === "nodes" && label === "Обзор") {
            await textIn("[data-resource-page]", prefix + "_wg");
            await button("Шлюзы", "[data-resource-page]");
            continue;
          }
          const info = await evaluate(() => {
            const d = document.querySelector('[role="dialog"]');
            return (
              d && {
                title: d.querySelector("h2")?.textContent,
                invalid: [
                  ...d.querySelectorAll("input:invalid,textarea:invalid"),
                ]
                  .filter((i) => i.value)
                  .map((i) => i.name),
              }
            );
          });
          assert.ok(info?.title, label);
          dialogs++;
          if (info.invalid.length) problems.push([page, label, info]);
          await escape();
        }
      }
    }
  }
  await size(1440);
  await openTab("cluster/api");
  await button("Отозвать ключ API", "main");
  await textIn(dialog, keyName);
  await button("Отозвать ключ API", dialog);
  await textIn("main", "Токенов пока нет");
  console.log("Walk", pages, dialogs, JSON.stringify(problems));
  assert.deepEqual(problems, []);
}

const rowMenu = (wait, index = 0, label = "") =>
  wait((index, label) => {
    const b = [
      ...document.querySelectorAll('main button[aria-haspopup="menu"]'),
    ].filter(
      (b) => b.ariaLabel?.startsWith("Действия") && b.getClientRects().length,
    )[index];
    if (!b || b.disabled) return false;
    // A state refresh can replace the trigger after pointerdown. Only click
    // an item in the open menu belonging to the current row.
    if (b.getAttribute("aria-expanded") === "true") {
      const menu = document.getElementById(b.getAttribute("aria-controls"));
      if (!menu?.getClientRects().length) return false;
      if (!label) return true;
      const item = [...menu.querySelectorAll('[role="menuitem"]:not([data-disabled])')]
        .find(node => node.textContent.trim() === label && node.getClientRects().length);
      if (!item) return false;
      item.click();
      return true;
    }
    b.dispatchEvent(
      new PointerEvent("pointerdown", {
        bubbles: true,
        cancelable: true,
        button: 0,
      }),
    );
    return false;
  }, index, label);

export async function checkAccessChanges({
  wait,
  button,
  accountItem,
  section,
  textIn,
  prefix,
}) {
  const dialog = '[role="dialog"]';
  await section("server", "VPN-сервер");
  await textIn("main [data-table-panel]", prefix + "_wg");
  for (const label of [
    "Настроить подключения",
    "Настроить IPv6",
    "Запустить",
  ]) {
    await rowMenu(wait);
    await accountItem(label);
    await textIn(dialog, label);
    await button("Отмена", dialog);
    await wait(() => !document.querySelector('[role="dialog"]'));
  }
  await section("users", "Пользователи");
  await textIn("main", prefix + "_phone");
  for (const subject of ["устройство", "пользователя"]) {
    for (const enable of [false, true]) {
      const action = (enable ? "Включить " : "Отключить ") + subject;
      if (enable) {
        await textIn("main", subject === "устройство" ? "Отключено устройство" : "Отключён пользователь");
        await rowMenu(wait, subject === "устройство" ? 1 : 0);
        await wait(label => [...document.querySelectorAll('[role="menuitem"][data-disabled]')].some(i => i.textContent === label),
          subject === "устройство" ? "Выдать профиль" : "Добавить устройство");
        await accountItem(subject === "устройство" ? "Изменить срок доступа устройства" : "Изменить общий лимит");
        await button("Отмена", dialog);
        await wait(() => !document.querySelector('[role="dialog"]'));
      }
      await button(action,"main");
      await textIn(dialog, "Иван " + prefix);
      await textIn(dialog, prefix + "_client");
      await button(action, dialog);
      await wait(() => !document.querySelector('[role="dialog"]'));
      await textIn("main", "Применение изменений");
      await wait(
        async (field, expected) => {
          const [g] = await (
            await window.netaroSession.request("/console/state")
          ).json();
          return (
            g.Accounts[0][field] === expected &&
            g.Items.some((i) => i.Kind === "profile" && i.Disabled === expected)
          );
        },
        subject === "устройство" ? "DeviceDisabled" : "Disabled",
        !enable,
      );
      await wait(
        (expected) =>
          [...document.querySelectorAll("main button")].some(
            (b) => b.textContent === "Добавить устройство",
          ) === expected,
        enable || subject === "устройство",
      );
    }
  }
  console.log("Stopped server forms and inherited user/device access PASS");
}

// Destructive lifecycle checks run last in the disposable cluster.
export async function resourceLifecycle({
  send,
  evaluate,
  wait,
  button,
  accountItem,
  openTab,
  textIn,
  fill,
  prefix,
}) {
  const dialog = '[role="dialog"]';
  await openTab("users");
  await textIn('#main[data-page="users"]', prefix + "_phone");
  const closed = () => wait(() => !document.querySelector('[role="dialog"]'));
  const edit = async (label, field, value) => {
    await rowMenu(wait, label === "Изменить срок доступа устройства" ? 1 : 0, label);
    if (field === "quota")
      await textIn(dialog, "Между замерами возможен перерасход.");
    if (field) await fill(dialog + ' input[name="' + field + '"]', value);
    if (field === "expires" && value) {
      const input = dialog + ' input[name="expires"]';
      await evaluate((selector) => document.querySelector(selector).focus(), input);
      for (const type of ["keyDown", "keyUp"])
        await send("Input.dispatchKeyEvent", {
          type, key: "Backspace", code: "Backspace", windowsVirtualKeyCode: 8,
        });
      await button("Применить", dialog);
      await textIn(dialog, "Введите дату полностью.");
      await fill(input, value);
    }
    await button(field ? "Применить" : label, dialog);
    await closed();
  };
  const checkItem = (kind, field, expected) =>
    wait(
      async (kind, field, expected) => {
        const [g] = await (
          await window.netaroSession.request("/console/state")
        ).json();
        const item = g.Items.find((i) => i.Kind === kind);
        return field ? item?.[field] === expected : !item;
      },
      kind,
      field,
      expected,
    );
  for (const [label, key, quota] of [
    ["Изменить общий лимит", "Global", 1000000],
    ["Изменить лимит на шлюзе", "Quota", 500000],
  ]) {
    await edit(label, "quota", String(quota));
    await checkItem("profile", key, quota);
  }
  for (const [label, field] of [
    ["Изменить срок доступа пользователя", "Expires"],
    ["Изменить срок доступа устройства", "DeviceExpires"],
  ]) {
    const expires = "2099-12-01T10:00";
    await edit(label, "expires", expires);
    const expected = Date.parse(expires + "Z") / 1000;
    await checkItem("profile", "Expires", expected);
    assert.equal(await evaluate(async (field) => {
      const [g] = await (await window.netaroSession.request("/console/state")).json();
      return g.Accounts[0][field];
    }, field), expected, label);
    await edit(label, "expires", "");
    await checkItem("profile", "Expires", 0);
  }
  await openTab("exits");
  await textIn("main", prefix + "_exit");
  const replaceConfig = async (file, disabled) => {
    const previous = await evaluate(async () =>
      (
        await (await window.netaroSession.request("/console/state")).json()
      )[0].Items.find((i) => i.Kind === "wg-exit"),
    );
    await rowMenu(wait);
    await accountItem("Настроить выход");
    await wait(() => {
      const field = document.querySelector(
        '[role="dialog"] [name="replace_config"]',
      );
      if (!field) return false;
      if (!field.checked) field.click();
      return !!document.querySelector(
        '[role="dialog"] textarea[name="config"]:enabled',
      );
    });
    const config = [
      "[Interface]",
      "PrivateKey = " +
        btoa(
          String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))),
        ),
      "Address = 10.78.0.1/32",
      "[Peer]",
      "PublicKey = " + previous.PublicKey,
      "Endpoint = " + previous.Endpoint,
      "AllowedIPs = 0.0.0.0/0",
    ].join("\n");
    if (disabled)
      await fill(dialog + ' input[name="checkurl"]', "http://10.78.0.2/health");
    if (file) {
      await evaluate((raw) => {
        const transfer = new DataTransfer();
        transfer.items.add(new File([raw], "replacement.conf"));
        document.querySelector(
          '[role="dialog"] input[name="config_file"]',
        ).files = transfer.files;
      }, config);
    } else await fill(dialog + ' textarea[name="config"]', config);
    await button("Применить", dialog);
    await closed();
    await wait(
      async (old, stopped) => {
        const [g] = await (
          await window.netaroSession.request("/console/state")
        ).json();
        const item = g.Items.find((i) => i.ID === old.ID);
        return (
          (stopped
            ? item?.ExitProfileVersion === old.Generation + 1
            : item?.Generation === old.Generation + 2 &&
              item.ExitProfileVersion === old.ExitProfileVersion &&
              !item.PreviousExit) &&
          item.Disabled === stopped &&
          item.Port === old.Port &&
          g.Jobs.some(
            (j) =>
              j.Target === old.ID &&
              j.Generation === old.Generation + 1 &&
              j.Result === "done",
          )
        );
      },
      previous,
      disabled,
    );
  };
  await replaceConfig(true, false);
  await textIn("main", "Новый конфиг не прошёл проверку");
  await edit("Остановить");
  await checkItem("wg-exit", "Disabled", true);
  await replaceConfig(false, true);
  await textIn("main", "Проверка при запуске");
  const page = "[data-resource-page]";
  const openResource = (name) => wait(name => {
    const row = [...document.querySelectorAll("main [data-table-panel] [data-row-primary]")]
      .find(el => el.firstElementChild?.textContent === name && el.getClientRects().length);
    if (!row) return false;
    row.click();
    return true;
  }, name);
  await openResource(prefix + "_exit");
  await button("Настройки", page);
  await wait(() => {
    const edit = document.querySelector('[data-resource-page] button[aria-label="Настроить выход"]:enabled');
    if (!edit) return false;
    edit.click();
    return true;
  });
  await fill(dialog + ' input[name="endpoint"]', "198.18.5.4:51821");
  await button("Применить", dialog);
  await closed();
  await button(prefix + "_exit", page);
  await checkItem("wg-exit", "Endpoint", "198.18.5.4:51821");
  await checkItem("wg-exit", "CheckURL", "http://10.78.0.2/health");
  await button("Запустить", page);
  await button("Запустить", dialog);
  await closed();
  await checkItem("wg-exit", "Disabled", false);
  await checkItem("wg-exit", "Endpoint", "198.18.5.4:1080");
  await textIn("main", "Новый конфиг не прошёл проверку");
  await textIn(page, prefix + "_exit");
  const generation = await evaluate(async () => {
    const [g] = await (await window.netaroSession.request("/console/state")).json();
    return g.Items.find(i => i.Kind === "wg-exit").Generation;
  });
  await edit("Повторить применение");
  await checkItem("wg-exit", "Generation", generation + 1);
  await textIn(page, "Применена · v" + (generation + 1));
  await button("Проверить IP", page);
  await button("Проверить внешний IP", dialog);
  await closed();
  await wait(async () => {
    const [g] = await (await window.netaroSession.request("/console/state")).json();
    const exit = g.Items.find(i => i.Kind === "wg-exit");
    return g.Jobs.some(j => j.Kind === "probe" && j.Target === exit.ID &&
      j.Generation === exit.Generation && j.Result && j.Result !== "pending");
  });
  await wait(() => /Внешний IP|Не удалось определить внешний IP/.test(
    document.querySelector("[data-resource-page]").innerText
  ) && !document.querySelector("[data-resource-page]").innerText.includes("ещё не проверяли"));
  await rowMenu(wait);
  await accountItem("Удалить выход");
  await button("Удалить выход", dialog);
  await closed();
  await checkItem("wg-exit");
  await wait(() => location.hash === "#/exits");
  await textIn("main", "Нет настроенных выходов");
  await openTab("profiles");
  await textIn("main", prefix + "_client");
  const clientTab = async (name) =>
    wait((name) => {
      const tab = [...document.querySelectorAll('main [role="tab"]')].find(
        (t) => t.textContent.startsWith(name),
      );
      if (!tab) return false;
      tab.dispatchEvent(
        new MouseEvent("mousedown", {
          bubbles: true,
          cancelable: true,
          button: 0,
        }),
      );
      return true;
    }, name);
  await edit("Отключить профиль");
  await checkItem("profile", "Disabled", true);
  await textIn("main", "10.77.0.2");
  await edit("Включить профиль");
  await checkItem("profile", "Disabled", false);
  await checkItem("profile", "Address", "10.77.0.2");
  await checkItem("profile", "KeyGeneration", 1);
  await edit("Перевыпустить профиль");
  await checkItem("profile", "KeyGeneration", 2);
  await edit("Отозвать профиль");
  await textIn("main", "Нет профилей");
  await clientTab("Архив");
  await textIn("main", prefix + "_client");
  await textIn("main", "Доступ отозван");
  await edit("Удалить профиль");
  await textIn("main", "Архив пуст");
  await clientTab("На шлюзе");
  await button("Выдать профиль", "main");
  await fill('input[name="name"]', prefix + "_quick");
  await textIn(dialog, "Создать «" + prefix + "_quick»");
  await wait(
    () =>
      document.querySelector('input[name="address"]')?.placeholder ===
      "Автоматически",
  );
  await button("Выдать профиль", '[role="dialog"]');
  await textIn("main", prefix + "_quick");
  await wait(async (name) => {
    const [g] = await (
      await window.netaroSession.request("/console/state")
    ).json();
    const account = g.Accounts.find((a) => a.Name === name);
    return (
      account &&
      g.Names[account.Device] === name &&
      g.Items.some(
        (i) =>
          i.Address === "10.77.0.2" &&
          i.Device === account.Device &&
          i.Owner === account.User &&
          g.Names[i.ID] === name,
      )
    );
  }, prefix + "_quick");
  console.log("Automatic user and device creation and confirmed IP reuse PASS");

  await openTab("server");
  await textIn("main", prefix + "_wg");
  await rowMenu(wait);
  await accountItem("Удалить сервер");
  await textIn(dialog, "Сначала отзовите профили");
  await button("Закрыть", dialog);
  await closed();
  await openTab("profiles");
  await textIn("main", prefix + "_quick");
  await edit("Отозвать профиль");
  await textIn("main", "Нет профилей");
  await openTab("server");
  await textIn("main", prefix + "_wg");
  await openResource(prefix + "_wg");
  await textIn(page, prefix + "_wg");
  await edit("Удалить сервер");
  await checkItem("wireguard");
  await textIn("main", "Добавьте первый VPN-сервер");
  await openTab("routing");
  await textIn("main", "Строгая маршрутизация");
  await textIn("main", "По умолчанию");
  assert.equal(
    await evaluate(() => !!document.querySelector("main table")),
    false,
  );
  console.log(
    "Quota, expiry, exit edit, start/stop, pause, rotation, revocation and archive-only removal PASS",
  );
}
