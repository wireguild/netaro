import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";

test("profile creation creates direct routing when absent, assigns the sole policy and respects explicit selection", async (t) => {
  const mock =
    "data:text/javascript,export let sent;export let state;export function respond(value){state=value}export async function panelRequest(path,opts){if(path==='/console/state')return Response.json(state);sent=opts.body;return state instanceof Response?state:{status:204}}";
  const hooks = registerHooks({
    resolve(specifier, ctx, next) {
      if (specifier === "./browser-session")
        return { shortCircuit: true, url: mock };
      return next(
        specifier.startsWith("./") && !specifier.endsWith(".ts")
          ? specifier + ".ts"
          : specifier,
        ctx,
      );
    },
  });
  try {
    globalThis.document = {
      querySelector: () => null,
      documentElement: { lang: "ru" },
    };
    const { editFields,quotaBytes,readGateways,expandDirectory, creationFields, newUserDialog, changeDialog, incompatibleGateways, compatibilityState, featureError, withRates } =
      await import("../frontend/src/master.ts");
    await t.test("overview rates resume after two readings in the same UTC month", () => {
      const midnight = Date.UTC(2026, 11, 1) / 1000;
      const sample = (seconds, RX, TX) => [{
        ID: "gw",
        Items: [{ Kind: "profile", ID: "p" }],
        States: { p: { Measured: midnight + seconds, Generation: 1, RX, TX } },
      }];
      const before = sample(-5, 1000, 500);
      const first = sample(0, 2000, 800);
      assert.equal(withRates(first, before)[0].Rates, undefined);
      assert.deepEqual(withRates(sample(5, 2500, 1800), first)[0].Rates,
        { rxBps: 100, txBps: 200 });
    });
    await t.test("accept Go nil maps and address slices in routing snapshots", async () => {
      const { respond } = await import(mock);
      const Items = [{ ID: "p", Kind: "policy", Domains: { host: null } }, { ID: "q", Kind: "policy", Domains: null }];
      const DNSHistory = [{ Policy: "p", Name: "host", Resolver: "dns", Addresses: null, At: 0 }];
      respond([{ ID: "gw", Revision: 0, Items, States: null, Report: { DNSHistory } }]);
      const [gateway] = await readGateways(new AbortController().signal);
      assert.deepEqual(gateway.Items, Items);
      assert.deepEqual(gateway.Report.DNSHistory, DNSHistory);
    });
    await t.test("reject invalid snapshots before replacing usable gateway data", async () => {
      const { respond } = await import(mock);
      const gateway = { ID: "gw", Revision: 0, Report: {}, Accounts: null, Items: null };
      const read = () => readGateways(new AbortController().signal);
      respond([gateway]);
      assert.deepEqual((await read())[0].Items, []);
      for (const snapshot of [
        {}, [null], [gateway, gateway], [{ ...gateway, ID: "" }],
        [{ ...gateway, Accounts: {} }], [{ ...gateway, Items: [null] }],
        [{ ...gateway, Report: { Status: "invalid" } }],
        [{ ...gateway, States: { x: null } }],
        [{ ...gateway, Report: { DNSHistory: {} } }],
        [{ ...gateway, Report: { DNSHistory: [null] } }],
        [{ ...gateway, Report: { DNSHistory: [{ Policy: "p", Name: "host", Resolver: "dns", At: 0, Addresses: "bad" }] } }],
        [{ ...gateway, Report: { RuleTraffic: [null] } }],
        [{ ...gateway, Report: { Destinations: {} } }],
        [{ ...gateway, Report: { RuleUsage: { id: "1" } } }],
        [{ ...gateway, Items: [{ ID: "p", Kind: "policy", Domains: { host: [false] } }] }],
        [{ ...gateway, Capabilities: [{}] }], [{ ...gateway, Capabilities: [{ Engine: 1 }] }],
        [{ ...gateway, Capabilities: [{ Engine: "wg", Features: {} }] }],
        [{ ...gateway, FeatureCatalog: {} }], [{ ...gateway, RequiredFeatures: [false] }],
        [{ ...gateway, AgentFeatures: [] }], [{ ...gateway, UsedFeatures: {} }],
        [{ ...gateway, Downloads: { p: "zip" } }], [{ ...gateway, Names: { p: {} } }],
        [{ ...gateway, Revision: "1" }], [{ ...gateway, SharedDirectory: true }],
      ]) {
        respond(snapshot);
        await assert.rejects(read(), /формате/);
      }
    });
    await t.test("a repeated sample cannot mask another profile's counter reset", () => {
      const sample = (rx) => ({
        ID: "gw", Rates: { rxBps: 100, txBps: 200 },
        Items: ["a", "b"].map(ID => ({ ID, Kind: "profile" })),
        States: {
          a: { Measured: 10, RX: 20, TX: 10 },
          b: { Measured: 10, RX: rx, TX: 5 },
        },
      });
      const old = sample(10);
      const { Rates, ...current } = sample(0);
      assert.equal(withRates([current], [old])[0].Rates, undefined);
      assert.deepEqual(withRates([{ ...old, Rates: undefined }], [old])[0].Rates, Rates);
    });
    await t.test("repeated readings cannot carry over rates from a disabled profile", () => {
      const sample = (Measured, disabled) => [{
        ID: "gw",
        Items: [{ ID: "a", Kind: "profile" }, { ID: "b", Kind: "profile", Disabled: disabled }],
        States: {
          a: { Measured, RX: Measured * 2, TX: Measured },
          b: { Measured, RX: Measured * 3, TX: Measured * 4 },
        },
      }];
      const old = withRates(sample(10, false), sample(5, false));
      assert.deepEqual(old[0].Rates, { rxBps: 5, txBps: 5 });
      assert.equal(withRates(sample(10, true), old)[0].Rates, undefined);
      assert.deepEqual(withRates(sample(15, true), old)[0].Rates, { rxBps: 2, txBps: 1 });
    });
    await t.test("compact gateway does not offer downloads for unknown formats", () => {
      assert.deepEqual(expandDirectory([]), []);
      const [gateway] = expandDirectory([{ DownloadKinds: { p: "unknown", q: "known" }, FormatsByKind: { known: [] } }]);
      assert.deepEqual(gateway.Downloads, { q: [] });
    });
    await t.test("compact gateway preserves download permissions and status", () => {
      const status = { ID: "ok", State: "running" };
      const formats = [{ID:"zip", Label:"Download"}];
      const [g, old] = expandDirectory([
        {Report:{Status:[status]}, DownloadKinds:{ok:"wg"}, FormatsByKind:{wg:formats}},
        {States:{ok:status}, Downloads:{ok:formats}},
      ]);
      assert.deepEqual(g.States, old.States);
      assert.deepEqual(g.Downloads, old.Downloads);
      assert.equal(g.Downloads.denied, undefined);
    });
    await t.test("shared directory keeps device names and isolates gateway quotas", () => {
      const alice = {User:"a",Device:"phone",Quota:42,Until:101};
      const bob = {User:"b",Device:"",Quota:0,Until:0};
      const [first,second,third] = expandDirectory([
        {Accounts:[alice,bob],Names:{phone:"Phone",server:"Private"}},
        {SharedDirectory:true, Names:{other:"Other"}},
        {SharedDirectory:true, Quotas:{b:{Quota:0,Until:202}}},
      ]);
      assert.deepEqual(second.Names,{phone:"Phone",other:"Other"});
      assert.deepEqual(second.Accounts,[{...alice,Quota:0,Until:0},bob]);
      assert.deepEqual(third.Accounts[1],{...bob,Until:202});
      assert.equal(first.Accounts[0].Quota,42);
      assert.equal(first.Accounts[1].Until,0);
    });
    await t.test("pause warnings identify only gateways with affected active profiles", () => {
      const current = { AgentFeatures: "profile-suspension-v1", Items: [] };
      const peer = { Kind: "profile", Device: "phone", Owner: "alice" };
      const old = { Items: [peer] };
      const other = { Items: [{ ...peer, Device: "tablet" }] };
      const paused = { Items: [{ ...peer, Disabled: true }] };
      const gateways = [current, old, other, paused];
      const affected = (op, id) => incompatibleGateways(gateways, current, op, id);
      assert.deepEqual(affected("disable-user", "alice"), [old, other]);
      assert.deepEqual(affected("disable-device", "phone"), [old]);
      assert.deepEqual(affected("disable-profile", "p"), []);
      assert.deepEqual(incompatibleGateways(gateways, old, "disable-profile", "p"), [old]);
      assert.deepEqual(incompatibleGateways(gateways, old, "revoke", "p"), []);
      old.AgentFeatures = "future,profile-suspension-v1";
      assert.deepEqual(affected("disable-device", "phone"), []);
    });
    await t.test("legacy settings stay distinct from blocked revisions", () => {
      const gateway = {
        AgentFeatures: "remote-update-v1",
        FeatureCatalog: ["dual-stack-v1", "remote-update-v1"],
        UsedFeatures: ["dual-stack-v1"],
      };
      assert.deepEqual(compatibilityState(gateway), {missing: ["dual-stack-v1"], blocked: []});
      gateway.RequiredFeatures = ["dual-stack-v1"];
      assert.deepEqual(compatibilityState(gateway).blocked, ["dual-stack-v1"]);
      gateway.AgentFeatures += ",dual-stack-v1";
      assert.deepEqual(compatibilityState(gateway), {missing: [], blocked: []});
      const response = new Response(null, {status: 409, headers: {"Netaro-Features": "dual-stack-v1"}});
      assert.match(featureError(response), /IPv4 и IPv6/);
    });
    const request = await import(mock);
    await t.test("policy conflicts match the whole media type without regard to case", async () => {
      const spec = changeDialog({ID:"gw", Revision:1}, () => {}, "", "policy", [], {kind:"policy"});
      try {
        for (const [type, message] of [
          ["Application/JSON; charset=utf-8", /укажите основной DNS политики/],
          ["application/jsonp", /уже есть профиль/],
        ]) {
          request.respond(new Response('{"code":"list.dns.required"}', {status:409, headers:{"Content-Type":type, "Netaro-Conflict":"profile"}}));
          await assert.rejects(spec.submit(spec.values, new AbortController().signal), message);
        }
      } finally {
        request.respond(undefined);
      }
    });
    await t.test("AWG listener edits preserve the selected kernel engine", async () => {
      const gateway = { ID: "gw", Revision: 7, Accounts: [] };
      for (const kind of ["awg1.5", "awg2.0", "awg3.1"]) {
        const fields = editFields(kind).listener;
        const spec = changeDialog(gateway, () => {}, "", "listener", fields,
          { id: "server", kind, kernelawg: true });
        const draft = Object.fromEntries(fields.map(({key}) => [key, spec.values[key]]));
        await spec.submit(draft, new AbortController().signal);
        assert.equal(request.sent.get("kernelawg"), "on", kind);
        assert.ok(creationFields(gateway, kind).some(f => f.key === "kernelawg"), kind);
      }
    });
    await t.test("changing device expiry preserves suspension and the exact UTC instant", async () => {
      const gateway = {
        ID: "gw", Revision: 7,
        Accounts: [{ User: "u", Device: "phone", DeviceDisabled: true }],
      };
      const spec = changeDialog(gateway, () => {}, "", "expire-device",
        [{ key: "expires", type: "datetime-local" }], { id: "phone", expires: 0 });
      await spec.submit({ ...spec.values, expires: "2026-03-08T23:59:59" }, new AbortController().signal);
      assert.equal(request.sent.get("action"), "expire-device");
      assert.equal(request.sent.get("id"), "phone");
      assert.equal(request.sent.get("expires"), String(Date.parse("2026-03-08T23:59:59Z") / 1000));
      assert.equal(request.sent.has("enabled"), false);
      assert.equal(request.sent.has("disabled"), false);
    });
    await t.test("only an empty expiry removes the time limit", async () => {
      const gateway = { ID: "gw", Revision: 7, Accounts: [] };
      const spec = changeDialog(gateway, () => {}, "", "expire-user",
        editFields("")["expire-user"], { id: "u", expires: 60 });
      const submit = expires => spec.submit({ ...spec.values, expires }, new AbortController().signal);
      await assert.rejects(submit("1970-01-01T00:00"), RangeError);
      await submit("1970-01-01T00:00:01");
      assert.equal(request.sent.get("expires"), "1");
      await submit("");
      assert.equal(request.sent.get("expires"), "0");
    });
    await t.test("rule quotas keep each byte up to the 9 million GB limit", async () => {
      const { monthlyInput, saveTargets } = await import("../frontend/src/routing-rule.ts");
      const policy = { Rules: [{ Destination: "@a" }], RuleSets: { "@a": {} } };
      for (const [monthly, bytes] of [["8999999.999999999", 8999999999999999], ["9000000", 9000000000000000], ["2.5", 2500000000], ["1e-9", 1], ["", 0]]) {
        const draft = { monthly, destination: "192.0.2.0/24", lists: [], enabled: true };
        const { sets } = await saveTargets(policy, 0, draft, new AbortController().signal);
        assert.equal(sets["@a"].MonthlyBytes, bytes, monthly);
        assert.equal(monthlyInput(bytes), monthly === "1e-9" ? "0.000000001" : monthly);
      }
    });
    await t.test("editing a quota preserves expiry beyond the calendar range", async () => {
      const gateway = { ID: "gw", Revision: 7, Accounts: [] };
      for (const expires of [253402300800, 9000000000000]) {
        const spec = changeDialog(gateway, () => {}, "", "limit",
          editFields("").limit, { id: "u", quota: 10, expires });
        await spec.submit({ ...spec.values, quota: "20" }, new AbortController().signal);
        assert.equal(request.sent.get("expires"), String(expires));
      }
    });
    await t.test("shared accounts keep exact user, device and gateway expiries", async () => {
      const raw = "9223372036854775807";
      const [, g] = expandDirectory([
        { ID: "a", Accounts: [{ User: "u", Device: "d" }], ExactExpiry: { u: raw }, ExactDeviceExpiry: { d: raw } },
        { ID: "b", SharedDirectory: true, ExactUntil: { u: raw } },
      ]);
      for (const action of ["limit", "expire-user", "expire-device"]) {
        const id = action === "expire-device" ? "d" : "u";
        const spec = changeDialog(g, () => {}, "", action, editFields("")[action],
          { id, expires: Number(raw) });
        await spec.submit(spec.values, new AbortController().signal);
        assert.equal(request.sent.get("expires"), raw);
        for (const expires of ["0", "-1", "9223372036854775808", "1e10"])
          await assert.rejects(spec.submit({ ...spec.values, expires }, new AbortController().signal), RangeError);
      }
    });
    await t.test("quotas round-trip exact int64 bytes even when only changing expiry", async () => {
      assert.equal(quotaBytes("1,5","GiB"),"1610612736");
      assert.equal(quotaBytes("0.25","MiB"),"262144");
      assert.equal(quotaBytes("0","GiB"),"0");
      for(const value of ["0.1","1e3","-1","","9223372036854775808"])
        assert.throws(()=>quotaBytes(value,"B"));
      for(const raw of ["9007199254740992","9007199254740993","9223372036854775807"]){
        const [first,second]=expandDirectory([
          {ID:"a",Accounts:[{User:"u",Quota:0,Global:Number(raw)}],ExactGlobal:{u:raw}},
          {ID:"b",SharedDirectory:true,Quotas:{u:{Quota:Number(raw),Until:0}},ExactQuota:{u:raw}}
        ]);
        assert.equal(first.Accounts[0].Quota,0);
        for(const action of ["global","limit"]){
          const spec=changeDialog(second,()=>{},"",action,[],{id:"u",quota:Number(raw)});
          await spec.submit({...spec.values,expires:"2030-12-01T10:00"},new AbortController().signal);
          assert.equal(request.sent.get("quota"),raw);
          assert.equal(request.sent.get("expires"),"1922349600");
        }
      }
    });
    const g = {
      ID: "gw",
      Revision: 1,
      Accounts: [],
      Items: [{ Kind: "vless", ID: "v" }],
    };
    await t.test("new user includes a device and profile by default", async () => {
      const dialog = newUserDialog(g, () => {}, "Add user", () => {});
      const signal = new AbortController().signal;
      assert.deepEqual(dialog.values, { issue: true, instance: "v" });
      const visible = (values) => dialog.fields
        .filter(f => !f.visibleWhen || f.visibleWhen(values)).map(f => f.key);
      assert.deepEqual(visible(dialog.values), ["name", "issue", "devicename", "profilename", "instance"]);
      assert.deepEqual(visible({ issue: false }), ["name", "issue"]);
      await dialog.submit({ ...dialog.values, name: "Alice" }, signal);
      for (const [key, value] of Object.entries({
        action: "create", kind: "profile", owner: "+", device: "+", instance: "v",
        username: "Alice", devicename: "Alice", name: "Alice", policy: "+",
      })) assert.equal(request.sent.get(key), value, key);
      await dialog.submit({ ...dialog.values, name: "Alice", devicename: "Phone", profilename: "Work" }, signal);
      assert.equal(request.sent.get("username"), "Alice");
      assert.equal(request.sent.get("devicename"), "Phone");
      assert.equal(request.sent.get("name"), "Work");
      assert.equal(request.sent.has("profilename"), false);
      assert.equal(request.sent.has("issue"), false);
      await dialog.submit({ name: "Alice", issue: false }, signal);
      assert.equal(request.sent.get("action"), "user");
      assert.equal(request.sent.get("name"), "Alice");
      assert.equal(request.sent.has("kind"), false);
      const bare = newUserDialog({ ...g, Items: [] }, () => {}, "Add user", () => {});
      assert.deepEqual(bare.fields.map(f => f.key), ["name"]);
    });
    const fields = () => creationFields(g, "profile");
    const choice = () => fields().find((f) => f.key === "policy");
    const submit = (draft) =>
      changeDialog(g, () => {}, "", "create", fields(), {
        kind: "profile",
      }).submit(draft, new AbortController().signal);
    const field = (key) => fields().find((f) => f.key === key);
    assert.deepEqual(
      field("owner").options.map((o) => o.value),
      ["+"],
    );
    assert.equal(field("device").visibleWhen({ owner: "+" }), false);
    assert.equal(field("address").visibleWhen({}), false);
    g.Items.push({ Kind: "wireguard", ID: "wg" });
    assert.equal(field("address").visibleWhen({ instance: "wg" }), true);
    await t.test("panel access is opt-in for the user, never a profile override", async () => {
      g.Local = true;
      assert.equal(field("panelaccess"), undefined);
      const fields = editFields("user")["panel-access-user"];
      assert.equal(fields[0].type, "checkbox");
      assert.equal(fields[0].label, "Доступ к админке");
      for (const enabled of [true, false]) {
        const edit = changeDialog(g, () => {}, "", "panel-access-user",
          fields, {id: "alice", panelaccess: !enabled});
        assert.equal(edit.values.panelaccess, !enabled);
        await edit.submit({panelaccess: enabled}, new AbortController().signal);
        assert.equal(request.sent.get("action"), "panel-access-user");
        assert.equal(request.sent.get("id"), "alice");
        assert.equal(request.sent.has("panelaccess"), enabled);
      }
      delete g.Local;
    });
    assert.equal(field("address").optional, true);
    assert.equal(field("address6").visibleWhen({ instance: "wg" }), false);
    g.Items[1].Address6 = "fd77::1/64";
    assert.equal(field("address6").visibleWhen({ instance: "wg" }), true);
    await submit({ name: "Phone", owner: "+" });
    assert.equal(request.sent.get("device"), "+");
    assert.equal(request.sent.get("owner"), "+");

    g.Accounts.push(
      { User: "u", Device: "phone" },
      { User: "u", Device: "old", DeviceDisabled: true },
      { User: "v", Device: "laptop" },
      { User: "blocked", Device: "tablet", Disabled: true },
    );
    assert.deepEqual(
      field("owner").options.map((o) => o.value),
      ["+", "u", "v"],
    );
    assert.deepEqual(
      field("device")
        .optionsWhen({ owner: "u" })
        .map((o) => o.value),
      ["+", "phone"],
    );
    const name = field("devicename");
    assert.equal(name.visibleWhen({ owner: "u", device: "phone" }), false);
    assert.equal(name.visibleWhen({ owner: "v", device: "phone" }), true);
    await submit({ owner: "u", device: "phone" });
    assert.equal(request.sent.has("owner"), false);
    assert.equal(request.sent.get("device"), "phone");
    assert.equal(choice(), undefined);
    assert.equal(request.sent.get("policy"), "+");
    g.Items.push({ Kind: "policy", ID: "first" });
    assert.equal(choice(), undefined);
    await submit({});
    assert.equal(request.sent.get("policy"), "first");
    g.Items.push({ Kind: "policy", ID: "second" });
    assert.deepEqual(
      choice().options.map((o) => o.value),
      ["first", "second"],
    );
    await submit({ policy: "second" });
    assert.equal(request.sent.get("policy"), "second");
  } finally {
    delete globalThis.document;
    hooks.deregister();
  }
});
