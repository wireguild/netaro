import { accessDate, utcInput, utcMillis, utcSeconds } from "../frontend/src/utc.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("expiry uses UTC even during a missing browser hour", (t) => {
  const previous = process.env.TZ;
  t.after(() => {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  });
  process.env.TZ = "America/New_York";
  const seconds = Date.parse("2026-03-08T02:30:17Z") / 1000;
  assert.equal(utcInput(seconds), "2026-03-08T02:30:17");
  assert.equal(utcSeconds(utcInput(seconds)), seconds);
  assert.equal(utcSeconds("2026-03-08T02:30"), seconds - 17);
  assert.equal(utcMillis("2026-03-08T02:30:17"), seconds * 1000);
  assert.equal(utcMillis("2026-03-08T08:15:17+05:45"), seconds * 1000);
  assert.equal(utcInput(0), "");
  assert.throws(() => utcSeconds("bad"), RangeError);
});

test("access dates distinguish unlimited access from timestamps beyond Date range", () => {
  assert.equal(accessDate(0), "—");
  assert.equal(accessDate(1), "1970-01-01 00:00:01 UTC");
  assert.equal(accessDate(9000000000000), "Unix 9000000000000");
  assert.equal(accessDate(1, undefined, () => "localized"), "localized UTC");
  assert.equal(accessDate(9000000000000, undefined, () => "Invalid Date"), "Unix 9000000000000");
  const raw = "9223372036854775807";
  assert.equal(accessDate(Number(raw), raw), "Unix " + raw);
  assert.equal(accessDate(Number(raw)), "Unix ≈" + Number(raw));
});

test("extended UTC years keep seconds in the access directory", () => {
  assert.equal(utcInput(253402300799), "9999-12-31T23:59:59");
  assert.equal(utcInput(253402300817), "+010000-01-01T00:00:17");
});

test("offset-free engine timestamps use the same UTC clock as the gateway", (t) => {
  const previous = process.env.TZ;
  t.after(() => {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  });
  process.env.TZ = "Asia/Tokyo";
  const seen = Date.parse("2026-07-01T10:00:30Z");
  for (const at of ["2026-07-01T10:00:00", "2026-07-01T12:00:00+02:00"])
    assert.equal(seen - utcMillis(at), 30_000);
});

test("invalid calendar days never roll into the next month", () => {
  assert.throws(() => utcSeconds("2026-02-29T12:30"), RangeError);
  assert.ok(Number.isNaN(utcMillis("2026-02-30")));
  assert.equal(utcMillis("2024-02-29T23:30:00-03:00"), Date.UTC(2024, 2, 1, 2, 30));
  assert.equal(utcSeconds("2024-02-29T12:30"), Date.UTC(2024, 1, 29, 12, 30) / 1000);
});
