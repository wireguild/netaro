import assert from "node:assert/strict";
import { test } from "node:test";
import { historyHours, showsTrafficDot, withHistoryGaps } from "../frontend/src/traffic-history.ts";

test("the detail menu starts each window on a local hour", () => {
  const previous = process.env.TZ;
  process.env.TZ = "Asia/Kathmandu";
  try {
    const hours = historyHours(new Date("2026-12-10T12:20:00+05:45").getTime());
    assert.equal(hours.length, 24);
    assert.equal(hours[0], new Date("2026-12-10T11:00:00+05:45").getTime());
    assert.equal(hours.at(-1), new Date("2026-12-09T12:00:00+05:45").getTime());
  } finally {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  }
});

test("the traffic series breaks across missing buckets and keeps measured zeroes", () => {
  assert.deepEqual(withHistoryGaps([
    { time: 1_000, rx: 30, tx: 0 },
    { time: 2_000, rx: 0, tx: 50 },
    { time: 20_000, rx: 11, tx: 12 },
  ], 1_000), [
    { time: 1_000, rx: 30, tx: 0 },
    { time: 2_000, rx: 0, tx: 50 },
    { time: 3_000 },
    { time: 20_000, rx: 11, tx: 12 },
  ]);
});

test("without an interval the chart keeps the available samples", () => {
  const points = [{ time: 1_000, tx: 12 }, { time: 20_000, tx: 34 }];
  assert.deepEqual(withHistoryGaps(points), points);
});

test("the detail menu skips the missing local hour at a half-hour DST change", () => {
  const previous = process.env.TZ;
  process.env.TZ = "Australia/Lord_Howe";
  try {
    const hours = historyHours(new Date("2026-10-04T04:20:00+11:00").getTime());
    assert.deepEqual(hours.slice(0, 3), [
      new Date("2026-10-04T03:00:00+11:00").getTime(),
      new Date("2026-10-04T01:00:00+10:30").getTime(),
      new Date("2026-10-04T00:00:00+10:30").getTime(),
    ]);
  } finally {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  }
});

test("isolated measured points, including zero, remain visible after a gap", () => {
  const points = [
    { time: 1_000, rx: 0 },
    { time: 2_000 },
    { time: 9_000, rx: 42, tx: 30 },
    { time: 10_000, tx: 33 },
  ];
  assert.deepEqual(points.map((_, i) => showsTrafficDot(points, i, "rx")), [true, false, true, false]);
  assert.deepEqual(points.map((_, i) => showsTrafficDot(points, i, "tx")), [false, false, false, false]);
});
