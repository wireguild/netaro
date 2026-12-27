import assert from "node:assert/strict";
import { test } from "node:test";
import { registerHooks } from "node:module";

const hooks = registerHooks({
  resolve(name, ctx, next) {
    return next(name === "./locale" || name === "./utc" ? name + ".ts" : name, ctx);
  },
});
globalThis.document = { documentElement: { lang: "ru" } };
const {
  profileExpiry,
  profileView,
  searchResources,
  affectedGroups,
  accessProgress,
  hiddenSelectionCount,
  directory,
  available,
  occupied,
  relatedProfiles,
  profileReasons,
} = await import("../frontend/src/access-model.ts");
hooks.deregister();

test("profile expiry distinguishes limits rounded to the same number", () => {
  const first = "9223372036854775806";
  const last = "9223372036854775807";
  const end = Number(first);
  const g = gateway("gw", end);
  const a = { ...g.Accounts[0], Expires: end, DeviceExpires: end };
  g.ExactExpiry = { u: last };
  g.ExactDeviceExpiry = { phone: first };
  g.ExactUntil = { u: last };
  assert.deepEqual(profileExpiry(g, a, end), { exact: first, sources: ["Срок устройства"] });
  g.ExactUntil.u = first;
  assert.deepEqual(profileExpiry(g, a, end), {
    exact: first, sources: ["Срок устройства", "На шлюзе · gw"],
  });
  delete g.ExactExpiry;
  assert.equal(profileExpiry(g, a, end).exact, undefined);
});

function gateway(id, until = 0) {
  return {
    ID: id,
    Name: id,
    Now: 100,
    Seen: 80,
    Names: { phone: "Pixel", laptop: "Work" },
    Accounts: [
      { User: "u", Name: "Anna", Device: "phone", Until: until },
      { User: "u", Name: "Anna", Device: "laptop", Until: until },
      { User: "v", Name: "Ivan", Device: "" },
    ],
    Items: [
      {
        Kind: "profile",
        Owner: "u",
        ID: id,
        Device: "phone",
        Instance: "server",
        Generation: 1,
      },
    ],
    States: { [id]: { Applied: 1, State: "running" } },
  };
}

test("the directory groups owners before pagination and keeps unassigned records", () => {
  const a = gateway("a"),
    b = gateway("b", 100);
  for (let i = 0; i < 31; i++)
    a.Accounts.push({ ...a.Accounts[0], Device: "extra" + i });
  const result = directory(a, [a, b]);
  assert.equal(result.users.length, 2);
  assert.equal(result.devices.length, 33);
  assert.match(result.users[0].search, /Pixel/);
  assert.equal(result.users[1].profiles.length, 0);
  assert.equal(result.children.get("u")[1].profiles.length, 0);
  const links = result.users[0].profiles;
  assert.equal(links.length, 2);
  assert.deepEqual(links.map(available), [true, false]);
  assert.deepEqual(profileReasons(links[1]), ["Истёк срок доступа на шлюзе"]);
  assert.equal(result.quotas.get("a").get("u").Until, 0);
});

test("inherited blocks, explicit pauses and stale measurements stay distinct", () => {
  const a = gateway("a");
  const p = directory(a, [a]).profiles[0].profiles[0];
  a.Paused = { a: true };
  p.account.DeviceDisabled = true;
  p.item.Disabled = true;
  a.States.a.Blocked = "monthly limit";
  assert.deepEqual(profileReasons(p), [
    "Отключено устройство",
    "Профиль на паузе",
    "Исчерпан лимит пользователя на шлюзе «a» за календарный месяц (UTC)",
  ]);
  p.account.DeviceDisabled = false;
  a.Stale = true;
  assert.deepEqual(profileReasons(p), ["Профиль на паузе"]);
  a.Paused = {};
  p.item.Disabled = false;
  assert.equal(available(p), false);
  a.Stale = false;
  a.States.a.Applied = 0;
  assert.equal(available(p), false);
  assert.deepEqual(profileReasons(p), []);
});

test("only confirmed release frees a device and server pair", () => {
  const g = gateway("a");
  const draft = { owner: "u", device: "phone", instance: "server" };
  assert.equal(occupied(g, { ...draft, owner: "v" }), undefined);
  assert.equal(occupied(g, { ...draft, instance: "other" }), undefined);
  g.Items[0].Disabled = true;
  assert.equal(occupied(g, draft).ID, "a");
  g.Revoking = { a: true };
  assert.equal(occupied(g, draft).ID, "a");
  g.Released = { a: true };
  assert.equal(occupied(g, draft), undefined);
  assert.equal(directory(g, [g]).profiles.length, 0);
});

test("confirmation separates paused profiles from new suspensions on all gateways", () => {
  const a = gateway("a"),
    b = gateway("b"),
    c = gateway("c");
  b.Items[0].Disabled = true;
  b.Paused = { b: true };
  c.Revoking = { c: true };
  a.Items.push({ ...a.Items[0], ID: "other", Device: "laptop" });
  const groups = relatedProfiles([a, b, c], "phone", true);
  assert.deepEqual(
    groups.map((g) => g.gateway.ID),
    ["a", "b"],
  );
  assert.deepEqual(
    groups.flatMap((g) =>
      g.profiles.filter((p) => !p.Disabled).map((p) => p.ID),
    ),
    ["a"],
  );
  assert.equal(
    relatedProfiles([a, b, c], "u", false).flatMap((g) => g.profiles).length,
    3,
  );
});

test("unknown block survives expiry and differs from inheritance", () => {
  const g = gateway("a", 100);
  const p = directory(g, [g]).profiles[0].profiles[0];
  p.item.Disabled = true;
  p.account.DeviceDisabled = true;
  assert.deepEqual(profileReasons(p), [
    "Отключено устройство",
    "Истёк срок доступа на шлюзе",
    "Причина отключения неизвестна",
  ]);
  g.Inherited = { a: true };
  assert.deepEqual(profileReasons(p), [
    "Отключено устройство",
    "Истёк срок доступа на шлюзе",
  ]);
});

test("confirmation waits for every gateway and the exact profile generation", () => {
  const a = gateway("a"),
    b = gateway("b");
  const groups = [a, b].map((g) => ({
    id: g.ID,
    name: g.Name,
    profiles: [{ id: g.ID, generation: g.ID === "a" ? 1 : 2 }],
  }));
  const status = () =>
    accessProgress({ groups, disabled: false, source: "a", revision: 2 }, [
      a,
      b,
    ]).map((r) => r.status);
  a.Revision = 1;
  a.Report = { Applied: 1 };
  b.Items[0].Generation = 2;
  b.Stale = true;
  assert.deepEqual(status(), ["pending", "stale"]);
  a.Revision = 2;
  a.Report.Applied = 2;
  assert.deepEqual(status(), ["succeeded", "stale"]);
  b.Stale = false;
  b.Revision = 4;
  b.Report = { Applied: 3 };
  assert.deepEqual(status(), ["succeeded", "pending"]);
  b.Report.Applied = 4;
  b.Items[0].Generation = 2;
  assert.equal(status()[1], "pending");
  b.States.b.Problem = "failed";
  assert.equal(status()[1], "error");
  b.States.b.Problem = "";
  b.States.b.Applied = 2;
  assert.deepEqual(status(), ["succeeded", "succeeded"]);
});

test("bulk assignment counts hidden profiles by ID even for equal names", () => {
  const rows = [
    { ID: "a", Name: "same" },
    { ID: "b", Name: "same" },
  ];
  assert.equal(hiddenSelectionCount(rows, rows), 0);
  assert.equal(hiddenSelectionCount(rows, [rows[1]]), 1);
  assert.equal(hiddenSelectionCount(rows, []), 2);
});

test("quick search includes remote VPN IPv6 and keeps server actions local", () => {
  const a = gateway("a"),
    b = gateway("b");
  const server = { ID: "server", Kind: "wireguard" };
  const policy = { ID: "policy", Kind: "policy" };
  a.Items.push(server, policy);
  b.Items[0].Address6 = "fd77::2";
  b.Items.push({ ...server, ID: "remote" });
  const results = searchResources([a, b], "a", policy);
  assert.deepEqual(
    results.map((r) => r.item.ID),
    ["a", "server", "b"],
  );
  assert.equal(
    results.find((r) => r.keywords.includes("fd77::2")).node.ID,
    "b",
  );
});

test("access progress excludes independent pauses and never confirms a superseded change", () => {
  const a = gateway("a"),
    b = gateway("b");
  b.Items[0].Disabled = true;
  b.Paused = { b: true };
  const groups = affectedGroups(
    relatedProfiles([a, b], "phone", true),
    true,
    true,
  );
  assert.deepEqual(groups, [
    { id: "a", name: "a", profiles: [{ id: "a", generation: 2 }] },
  ]);
  const update = { groups, disabled: true, source: "a", revision: 2 };
  const status = () => accessProgress(update, [a, b])[0].status;
  a.Items[0].Generation = 2;
  a.Items[0].Disabled = true;
  a.Inherited = { a: true };
  a.Revision = 2;
  a.Report = { Applied: 1 };
  a.Stale = true;
  a.AwaitingRevision = true;
  a.States.a.Blocked = "monthly limit";
  assert.equal(status(), "pending");
  assert.match(
    profileReasons(directory(a, [a]).profiles[0].profiles[0]).at(-1),
    /По последнему отчёту/,
  );
  const enable = () =>
    affectedGroups(relatedProfiles([a, b], "u", false), false, false);
  assert.equal(enable().length, 1);
  a.Accounts[0].DeviceDisabled = true;
  assert.equal(enable().length, 0);
  a.Revision = 3;
  a.Report.Applied = 3;
  a.Stale = false;
  a.AwaitingRevision = false;
  a.Items[0].Disabled = false;
  a.Items[0].Generation = 3;
  a.States.a.Applied = 3;
  assert.equal(status(), "superseded");
});

test("all gateways keeps the selected gateway archive count and needs multiple gateways", () => {
  const g = gateway("a");
  g.Released = { a: true };
  for (const id of ["", "all", "archive", "a"]) {
    const view = profileView(g, "profiles", id, 2);
    assert.deepEqual(view.archived, g.Items);
    assert.equal(view.allGateways, id === "all");
    assert.equal(view.archive, id === "archive" || id === "a");
  }
  assert.equal(profileView(g, "profiles", "all", 1).allGateways, false);
});

test("directory keeps numeric ordering for users and devices", () => {
  const g = {
    ID: "gw", Items: [],
    Accounts: [10, 2, 1].map(n => ({ User: "u" + n, Device: "d" + n })),
  };
  const model = directory(g, [g]);
  assert.deepEqual(model.users.map(r => r.id), ["u1", "u2", "u10"]);
  assert.deepEqual(model.devices.map(r => r.id), ["d1", "d2", "d10"]);
});
