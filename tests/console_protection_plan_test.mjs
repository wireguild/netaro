import assert from "node:assert/strict";
import { test } from "node:test";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const { differences, forGateway, hostTemplatePolicy, panelDraft, policyFromDraft, protectionChanged } = await import(process.env.NETARO_TEST_ROOT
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

test("local panel drafts follow the listener and retain preset restrictions", () => {
  for (const Source of ["", "trusted"]) {
    const Rules = [22, 8443].map(Port => ({ Protocol: "tcp", Port, Source, Deny: false, Until: 0 }));
    const saved = { Enabled: true, DefaultDeny: true, SSHPort: 22, PanelPort: 8443, Rules };
    const draft = panelDraft(saved, 443);
    assert.equal(draft.PanelPort, 443);
    assert.deepEqual(draft.Rules, [Rules[0], { ...Rules[1], Port: 443 }]);
    assert.equal(panelDraft(draft, 9443).Rules[1].Port, 9443);
    assert.equal(saved.Rules[1].Port, 8443);
    assert.equal(panelDraft(saved, undefined), saved);
  }
  assert.equal(panelDraft({ PanelPort: 0, Rules: [] }, 9443).PanelPort, 9443);
});

test("panel port detection does not grant access or rewrite custom rules", () => {
  const ssh = { Protocol: "tcp", Port: 22, Source: "", Deny: false, Until: 0 };
  const old = { ...ssh, Port: 8443 };
  for (const Rules of [[ssh], [old], [ssh, old, ssh], ...[
    { Deny: true }, { Source: "192.0.2.1" }, { Protocol: "udp" },
    { Until: 100 }, { Destination: "192.0.2.2" }, { Family: "ip" },
  ].map(patch => [ssh, { ...old, ...patch }])]) {
    const policy = { DefaultDeny: true, SSHPort: 22, PanelPort: 8443, Rules };
    assert.deepEqual(panelDraft(policy, 443).Rules, Rules);
  }
});

test("shared presets only grant the panel port on the master host", () => {
  const Rules = [22, 443].map(Port => ({ Protocol: "tcp", Port, Source: "trusted", Deny: false, Until: 0 }));
  const template = { DefaultDeny: true, SSHPort: 22, PanelPort: 443, Rules };
  const remote = hostTemplatePolicy(template, { PanelPort: 0 });
  assert.equal(remote.PanelPort, 0);
  assert.deepEqual(remote.Rules, [Rules[0]]);
  const restricted = hostTemplatePolicy(template, { PanelPort: 6443, DenyPanel: ["192.0.2.4"] });
  assert.equal(restricted.PanelPort, 6443);
  assert.deepEqual(restricted.DenyPanel, ["192.0.2.4"]);
  assert.deepEqual(restricted.Rules, [Rules[0]]);
  const local = hostTemplatePolicy(template, {}, 9443);
  assert.deepEqual(local.Rules, [Rules[0], { ...Rules[1], Port: 9443 }]);
  assert.equal(template.Rules[1].Port, 443);
});
