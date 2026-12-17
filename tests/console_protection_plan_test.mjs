import assert from "node:assert/strict";
import { test } from "node:test";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const { differences, forGateway } = await import(process.env.NETARO_TEST_ROOT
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
