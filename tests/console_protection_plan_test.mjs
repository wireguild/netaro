import assert from "node:assert/strict";
import { test } from "node:test";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const { differences, forGateway, policyFromDraft, protectionChanged } = await import(process.env.NETARO_TEST_ROOT
  ? pathToFileURL(resolve(process.env.NETARO_TEST_ROOT, "frontend/src/protection-plan.ts"))
  : new URL("../frontend/src/protection-plan.ts", import.meta.url));

const initial = { Enabled: true, Isolate: true, Rules: [], Profiles: { client: "admin" }, DenyVPN: ["192.0.2.1"] };
const proposed = { Enabled: true, Isolate: true, Rules: [{ Protocol: "tcp", Port: 2323, Deny: true }] };

test("template comparison ignores local grants and IP restrictions but detects rule order and deletion", () => {
  const local = { ...initial, Access: { client: { SSH: true } }, DenyPanel: ["192.0.2.5"] };
  const effective = forGateway(proposed, local);
  assert.deepEqual(effective, { ...local, Rules: proposed.Rules });
  assert.deepEqual(differences(effective, proposed), []);
  assert.deepEqual(differences(effective, initial), ["Rules"]);
  const rules = [...proposed.Rules, { ...proposed.Rules[0], Deny: false }];
  assert.deepEqual(differences({Rules:rules}, {Rules:rules.toReversed()}), ["Rules"]);
});

test("a template cannot supply missing local permissions or restrictions", () => {
  const template = { ...initial, Access: { client: { SSH: true } }, DenyPanel: ["192.0.2.2"] };
  const effective = forGateway(template, { Profiles: {} });
  assert.deepEqual(effective, { Enabled: true, Isolate: true, Rules: [], Profiles: {} });
  assert.equal(template.Access.client.SSH, true);
});

test("only notification changes can skip the gateway trial", () => {
  const next = { Notify: { ssh_ban: true }, ...initial };
  assert.equal(protectionChanged(initial, next), false);
  for (const change of [{ Enabled: false }, { Profiles: {} }, { Access: { client: { SSH: true } } },
    { DenyVPN: [] }, { DenyPanel: ["192.0.2.2"] }, { Trusted: ["192.0.2.3"] }, { Rules: proposed.Rules }]) {
    assert.equal(protectionChanged(initial, { ...next, ...change }), true);
  }
});

test("host trials omit client grants and editor-only rule IDs", () => {
  const rule = { Protocol: "tcp", Port: 22, Source: "", Deny: false, Until: 0 };
  const draft = { Enabled: true, Rules: [{ ...rule, draftID: "editor" }] };
  const policy = policyFromDraft(draft, "192.0.2.1, 192.0.2.2");
  assert.deepEqual(JSON.parse(JSON.stringify(policy)), {
    Enabled: true, Rules: [rule], Trusted: ["192.0.2.1", "192.0.2.2"],
  });
});

test("client grants retain permissions and explicit removal of all grants", () => {
  const Access = { client: { SSH: true, Networks: ["", "192.0.2.0/24"] } };
  assert.deepEqual(policyFromDraft({ ...initial, Access }, "").Access,
    { client: { SSH: true, Networks: ["192.0.2.0/24"] } });
  assert.deepEqual(policyFromDraft({ ...initial, Access: {} }, "").Access, {});
});
