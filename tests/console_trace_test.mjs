import assert from "node:assert/strict";
import { test } from "node:test";

globalThis.localStorage = { getItem: key => key === "awgr.lang" ? "ru" : null };
const { traceAddress, traceError, traceGroups, traceReason } = await import("../frontend/src/route-trace.ts");

test("route checks normalize international names and preserve IPs and invalid input", () => {
  assert.equal(traceAddress(" пример.рф "), "xn--e1afmkfd.xn--p1ai");
  for (const raw of ["::1", "8.8.8.8", "https://пример.рф", "user@пример.рф"]) {
    assert.equal(traceAddress(raw), raw);
  }
});

test("route errors distinguish gateway and DNS failures without reflecting raw data", async () => {
  const message = code => traceError(new Response(code + "\n", { status: 502 }));
  assert.match(await message("dns_timeout"), /DNS-сервер/);
  assert.match(await message("gateway_timeout"), /10 секунд/);
  assert.match(await message("policy_conflict"), /разные выходы/);
  assert.match(await message("unsupported"), /Обновите агент/);
  assert.equal(await message("private text"), "Ошибка проверки маршрута (HTTP 502).");
});

test("route checks retain the queried IP for a default route", () => {
  assert.deepEqual(traceGroups("::1", { Destination: "", Exit: "deny" }), [
    { exit: "deny", reason: undefined, target: undefined, addresses: [{ ip: "::1", rule: "" }] },
  ]);
});

test("domain checks group both address families by exit and preserve matched rules", () => {
  const groups = traceGroups("example.net", { Routes: {
    "2001:db8::1": { Destination: "2001:db8::/32", Exit: "direct" },
    "192.0.2.1": { Destination: "example.net", Exit: "vpn" },
    "192.0.2.2": { Destination: "192.0.2.2/32", Exit: "direct" },
  } });
  assert.deepEqual(groups, [
    { exit: "direct", reason: undefined, target: undefined, addresses: [
      { ip: "2001:db8::1", rule: "2001:db8::/32" },
      { ip: "192.0.2.2", rule: "192.0.2.2/32" },
    ] },
    { exit: "vpn", reason: undefined, target: undefined, addresses: [{ ip: "192.0.2.1", rule: "example.net" }] },
  ]);
});

test("a missing tunnel address and an explicit deny stay distinct", () => {
  const groups = traceGroups("example.net", { Routes: {
    "2a00:1450:4017:823::200e": { Destination: "::/0", Exit: "deny", Target: "west", Reason: "no_ipv6" },
    "192.0.2.1": { Destination: "192.0.2.0/24", Exit: "deny", Reason: "rule_deny" },
  } });
  assert.equal(groups.length, 2);
  assert.equal(groups[0].target, "west");
  assert.equal(traceReason(groups[0].reason, "awg_DE"), "У выхода «awg_DE» нет IPv6-адреса.");
  assert.equal(traceReason(groups[1].reason, ""), "Трафик запрещён правилом.");
});
