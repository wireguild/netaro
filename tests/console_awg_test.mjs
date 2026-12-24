import { test } from "node:test";
import assert from "node:assert/strict";
import {
  awgValues,
  generateAWG,
  parameterRole,
  keepaliveValue,
  timing,
  signatures,
  junk,
  headers,
  padding,
  templates,
  signatureSize,
} from "../frontend/src/awg-options.ts";

test("AWG server defaults and overrides respect the engine version", () => {
  const old = awgValues({ Kind: "awg1.5", H2: "88" });
  assert.equal(old.H2, "88");
  assert.equal(old.S3, undefined);
  assert.equal(old.RekeyTimeout, undefined);
  const modern = awgValues({
    Kind: "awg3.1",
    AWGOptions: '{"RekeyTimeout":"5-8","I2":"<t>"}',
  });
  assert.equal(modern.S3, "12");
  assert.equal(modern.RekeyTimeout, "5-8");
  assert.equal(modern.I2, "<t>");
  assert.equal(modern.RandomTrailers, "on");
});
test("imported profiles never inherit generated options or an older report", () => {
  const item = { Kind: "awg-exit", Generation: 3, ImportedAWG: true };
  const report = { Generation: 3, AWGProfile: '{"Jc":"4","S1":"12"}' };
  assert.equal(awgValues(item), null);
  assert.equal(awgValues(item, { ...report, Generation: 2 }), null);
  assert.deepEqual(awgValues(item, report), { Jc: "4", S1: "12" });
  assert.deepEqual(awgValues({ ...item, AWGOptions: "{}" }, report), {});
});
test("signature templates fit the packet limit and invalid tags are rejected", () => {
  for (const [name, value] of Object.entries(templates)) {
    const size = signatureSize(value);
    assert.ok(size <= 1400 && (size > 0 || name === "none"), name);
  }
  assert.equal(signatureSize(templates.response), 55);
  assert.equal(signatureSize("<r 40><t><b 0xaaff>"), 46);
  for (const raw of ["<r 0>", "<b 0xf>", "a<t>", "<t>\n<x>", "<b 0xzz>"])
    assert.ok(Number.isNaN(signatureSize(raw)));
});

test("AWG parameter ownership and keepalive ranges survive editing", () => {
  for (const key of [...headers, ...padding, "HeaderProtectionKey"])
    assert.equal(parameterRole(key), "server", key);
  for (const key of [...junk, ...signatures, ...Object.keys(timing)])
    assert.equal(parameterRole(key), "client", key);
  assert.equal(
    keepaliveValue({ ClientKeepalive: 25, ClientKeepaliveMax: 35 }),
    "25-35",
  );
  assert.equal(keepaliveValue({ ClientKeepalive: 25 }), "25");
  assert.equal(keepaliveValue({}), "");
});

test("AWG 1.5 and 2.0 generate valid distinct padding and headers", () => {
  for (const kind of ["awg1.5", "awg2.0"])
    for (let i = 0; i < 100; i++) {
      const patch = generateAWG(kind, {});
      assert.ok([4, 5, 6].includes(Number(patch.jc)));
      assert.equal(patch.jmin, "10");
      assert.equal(patch.jmax, "50");
      const pads = [patch.s1, patch.s2, patch.s3, patch.s4]
        .filter((x) => x !== undefined)
        .map(Number);
      assert.equal(pads.length, kind === "awg1.5" ? 2 : 4);
      assert.equal(new Set(pads).size, pads.length);
      const sizes = pads
        .slice(0, 3)
        .map((value, index) => value + [148, 92, 64][index]);
      assert.equal(new Set(sizes).size, sizes.length);
      const spans = headers.map((h) =>
        patch[h.toLowerCase()].split("-").map(Number),
      );
      assert.equal(new Set(spans.flat()).size, kind === "awg1.5" ? 4 : 8);
      for (const [index, span] of spans.entries()) {
        assert.ok(span[0] >= 5 && span.at(-1) < 2147483647);
        if (kind === "awg2.0") {
          assert.ok(span[0] < span[1]);
          if (index) assert.ok(spans[index - 1][1] < span[0]);
        } else assert.equal(span.length, 1);
      }
      assert.equal(patch.rotateheader, undefined);
      assert.equal(patch.rekeytimeout, undefined);
    }
});

test("AWG 3.1 defaults propose one rotation only for an existing server", () => {
  const before = { H1: "101", I1: "<t>", RekeyTimeout: "7-9" };
  const edit = generateAWG("awg3.1", before);
  assert.equal(edit.rotateheader, true);
  assert.equal(generateAWG("awg3.1").rotateheader, undefined);
  assert.deepEqual(
    padding.map((k) => edit[k.toLowerCase()]),
    ["12", "12", "12", "12"],
  );
  assert.deepEqual(
    headers.map((k) => edit[k.toLowerCase()]),
    ["1", "2", "3", "4"],
  );
  for (const [key, value] of Object.entries(timing))
    assert.equal(edit[key.toLowerCase()], value);
  assert.equal(edit.i1, undefined);
  assert.equal(edit.headerprotectionkey, undefined);
  assert.equal(edit.clientmtu, undefined);
  assert.equal(edit.clientkeepalive, undefined);
  assert.deepEqual(before, { H1: "101", I1: "<t>", RekeyTimeout: "7-9" });
});

test("exit generation only touches client options supported by its profile", () => {
  for (const options of [
    {},
    timing,
    { S1: "17", H1: "25-35", I1: "<t>", RekeyTimeout: "2-3" },
  ]) {
    const patch = generateAWG("awg-exit", options);
    const keys = [
      ...junk,
      ...Object.keys(timing).filter((name) => name in options),
    ].map((k) => k.toLowerCase());
    assert.deepEqual(Object.keys(patch).sort(), keys.sort());
    assert.equal(patch.rotateheader, undefined);
  }
  assert.deepEqual(generateAWG("wireguard"), {});
});
