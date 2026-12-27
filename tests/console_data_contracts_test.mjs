import assert from "node:assert/strict";
import { test } from "node:test";
import { validRoutingFields, isRouteLists, ruleName } from "../frontend/src/routing-default.ts";
import { readPolicy, differences } from "../frontend/src/protection-plan.ts";
import { isGatewayRates, isSamples } from "../frontend/src/traffic-history.ts";
import { isRowCursor } from "../frontend/src/table-page.ts";

test("routing dictionaries reject invalid rules, groups, list versions and targets", () => {
  const list = { ID: "id", Name: "list", Count: 3, Updated: 0 };
  const set = { Targets: null, Lists: [list] };
  assert.ok(validRoutingFields({ Rules: null, Groups: null, RuleSets: { id: set } }));
  assert.equal(ruleName(set), "list");
  assert.equal(ruleName({ Targets: null }, "manual"), "manual");
  for (const fields of [
    { Rules: [null] }, { Rules: [{ Destination: "host", Exit: 0 }] },
    { Groups: { group: ["a", null] } }, { BalanceFallbacks: { group: false } },
    { RuleSets: { id: { Targets: "host" } } },
    { RuleSets: { id: { ...set, Lists: [{ ...list, Updated: "0" }] } } },
  ]) assert.equal(validRoutingFields(fields), false);
});

test("routing summaries require an array with usable source metadata", () => {
  const source = { ID: "id", Name: "list", Count: 0, Updated: 0, Source: "", Entries: "", Failed: false, NetworksOnly: true };
  assert.ok(isRouteLists([]));
  assert.ok(isRouteLists([source]));
  for (const data of [{}, [null], [{ ...source, NetworksOnly: 1 }], [{ ...source, Entries: null }], [{ ...source, Source: [] }]])
    assert.equal(isRouteLists(data), false);
});

test("traffic counters and gateway rates are distinct, including absent baselines", () => {
  const gateway = [{ Bucket: 5, RXRate: null, TXRate: 0, SyncMicros: 0 }];
  const profile = [{ Bucket: 5, Measured: 301, Generation: 1, RX: 0, TX: 0 }];
  assert.ok(isGatewayRates(gateway));
  assert.ok(isSamples(profile));
  assert.equal(isSamples(gateway), false);
  assert.equal(isGatewayRates(profile), false);
  for (const data of [null, {}, false, [null], [{...profile[0], RX: "0"}], [{...gateway[0], RXRate: "0"}]]) {
    assert.equal(isSamples(data), false);
    assert.equal(isGatewayRates(data), false);
  }
});

test("firewall drafts preserve explicit settings and reject invalid grants or rules", () => {
  const raw = {
    VPNOnly: false, Escalate: false, LogDrops: false, Enabled: true, DefaultDeny: true,
    Isolate: false, AutoBan: true, PanelPort: 443, SSHPort: 22, Threshold: 6, Window: 60,
    Duration: 120, Profiles: null, Rules: null, Trusted: null, Notify: null, Access: null,
  };
  const policy = readPolicy(raw);
  assert.deepEqual(policy.Trusted, []);
  assert.deepEqual(policy.Rules, []);
  assert.deepEqual(policy.Profiles, {});
  assert.equal(raw.Rules, null);
  const grant = { Panel: false, SSH: true, Networks: ["192.0.2.0/24"] };
  const rule = { Protocol: "tcp", Port: 22, Source: "trusted", Deny: false, Until: 0 };
  const edited = readPolicy({ ...raw, Access: { a: grant }, Rules: [rule] });
  assert.deepEqual(edited.Access.a, grant);
  assert.deepEqual(differences(policy, edited), ["Rules"]);
  for (const invalid of [{ Access: { a: null } }, { Access: { a: { SSH: "true" } } },
    { Rules: [{ ...rule, Port: "22" }] }, { Trusted: [0] }, { Enabled: "false" }, { Notify: { a: "yes" } }])
    assert.equal(readPolicy({ ...raw, ...invalid }), undefined);
});

test("list memory distinguishes cursor values from other workspace state", () => {
  const cursor = { key: "id", hint: 0, before: false };
  assert.ok(isRowCursor(cursor));
  for (const value of [null, "id", [cursor], { ...cursor, before: 1 }, { ...cursor, hint: 1.5 }])
    assert.equal(isRowCursor(value), false);
});
