import assert from "node:assert/strict";
import { test } from "node:test";
import { sampleRates, hostHistory, historyHourEnd, historyHours, showsTrafficDot, withHistoryGaps } from "../frontend/src/traffic-history.ts";

test("the detail menu starts each window on a UTC hour", () => {
  const previous = process.env.TZ;
  process.env.TZ = "Asia/Kathmandu";
  try {
    const hours = historyHours(new Date("2026-12-10T12:20:00+05:45").getTime());
    assert.equal(hours.length, 24);
    assert.equal(hours[0], new Date("2026-12-10T05:00:00Z").getTime());
    assert.equal(hours.at(-1), new Date("2026-12-09T06:00:00Z").getTime());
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

test("the detail menu keeps UTC hours at a half-hour DST change", () => {
  const previous = process.env.TZ;
  process.env.TZ = "Australia/Lord_Howe";
  try {
    const hours = historyHours(new Date("2026-10-04T04:20:00+11:00").getTime());
    assert.deepEqual(hours.slice(0, 3), [
      new Date("2026-10-03T16:00:00Z").getTime(),
      new Date("2026-10-03T15:00:00Z").getTime(),
      new Date("2026-10-03T14:00:00Z").getTime(),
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

test("selected hours cover every sample across half-hour DST shifts", (t) => {
  const previous = process.env.TZ;
  t.after(() => {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  });
  process.env.TZ = "Australia/Lord_Howe";
  for (const [anchor, sample] of [
    ["2026-10-04T04:20:00+11:00", "2026-10-04T02:45:00+11:00"],
    ["2026-10-04T03:20:00+11:00", "2026-10-04T02:45:00+11:00"],
    ["2026-04-05T03:20:00+10:30", "2026-04-05T01:45:00+10:30"],
  ]) {
    const end = Date.parse(anchor);
    const time = Date.parse(sample);
    const windows = historyHours(end).filter(start => start <= time && time < historyHourEnd(end, start));
    assert.equal(windows.length, 1, sample);
  }
});

test("a stale detail selection expires when the next hour completes", () => {
  const opened = Date.UTC(2026, 11, 10, 12, 45);
  const next = Date.UTC(2026, 11, 10, 13, 0);
  const oldest = historyHours(opened).at(-1);
  assert.equal(historyHourEnd(opened, oldest), historyHours(opened).at(-2));
  assert.equal(historyHourEnd(next, oldest), undefined);
  assert.equal(historyHourEnd(next, historyHours(next)[0]), next);
});

test("host metrics break at a missing UTC bucket even when samples are only 61 seconds apart", () => {
  const sample = At => ({ At, CPU: 0, Used: 1, Total: 4, SyncMicros: 10700 });
  const { points } = hostHistory([sample(119), sample(180)], "1h", 180);
  assert.deepEqual(points[0], { time: 119000, cpu: 0, memory: 25, latency: 10.7 });
  assert.deepEqual(points[1], { time: 120000 });
  assert.equal(points[2].time, 180000);
  const sparse = hostHistory([sample(300), sample(899), sample(1200)], "24h", 1200);
  assert.deepEqual(sparse.points.map(p => p.time), [300000, 899000, 900000, 1200000]);
});

test("three hours of host metrics have half-hour ticks", () => {
  const { ticks, domain } = hostHistory([], "3h", 10800);
  assert.deepEqual(domain, [0, 10800000]);
  assert.deepEqual(ticks, [0, 1800000, 3600000, 5400000, 7200000, 9000000, 10800000]);
});

test("one host sample keeps the whole period and missing values stay unknown", () => {
  const { points, ticks, domain } = hostHistory([{ At: 1200, CPU: null, Used: 0, Total: 0, SyncMicros: 0 }], "15m", 1260);
  assert.deepEqual(domain, [360000, 1260000]);
  assert.deepEqual(ticks, [360000, 540000, 720000, 900000, 1080000, 1260000]);
  assert.deepEqual(points, [{ time: 1200000, cpu: undefined, memory: undefined, latency: undefined }]);
});

test("profile rates use client directions while servers keep gateway directions", () => {
  const samples = [
    { Measured: 100, Generation: 1, RX: 500, TX: 700 },
    { Measured: 110, Generation: 1, RX: 570, TX: 3090 },
  ];
  const client = sampleRates(samples, "1h", true)[1];
  const gateway = sampleRates(samples, "1h", false)[1];
  assert.deepEqual([client.rx, client.tx], [239, 7]);
  assert.deepEqual([gateway.rx, gateway.tx], [7, 239]);
});

test("minute jitter does not split a continuous traffic series", () => {
  const data = [{ time: 61000, rx: 1 }, { time: 124000, rx: 2 }, { time: 242000, rx: 3 }];
  assert.deepEqual(withHistoryGaps(data,60000),[data[0],data[1],{time:180000},data[2]]);
});

test("traffic axis spans the requested window regardless of sample count", async () => {
  const {trafficTimeline} = await import("../frontend/src/traffic-history.ts");
  const end = Date.UTC(2026,11,25,17,0);
  for (const [range,hours] of [["1h",1],["3h",3],["30d",720]]) {
    const {domain,ticks}=trafficTimeline(range,end);
    assert.deepEqual(domain,[end-hours*3600000,end]);
    assert.equal(ticks[0],domain[0]);
    assert.equal(ticks.at(-1),end);
    assert.ok(ticks.length<=8);
  }
});

test("chart placement follows receipt minutes but speed uses elapsed seconds", () => {
  const values = [58,120,178].map((Measured,i)=>({Measured,Bucket:i+1,RX:Measured*4,TX:Measured*2,Generation:1}));
  const points = withHistoryGaps(sampleRates(values,"1h",false),60000);
  assert.deepEqual(points.map(p=>p.time),[60000,120000,180000]);
  assert.equal(points[1].rx,4);
  assert.equal(points[2].tx,2);
});

test("traffic units scale decimal bits and binary bytes independently", async () => {
  const {rate, volume} = await import("../frontend/src/traffic-units.ts");
  assert.equal(rate(0, "bits"), "0 bit/s");
  assert.equal(rate(125, "bits"), "1 kbit/s");
  assert.equal(rate(654.9 * 1024, "bits"), "5.36 Mbit/s");
  assert.equal(rate(125e6, "bits"), "1 Gbit/s");
  assert.equal(rate(125e9, "bits"), "1 Tbit/s");
  assert.equal(rate(1024, "bytes"), "1 KiB/s");
  assert.equal(rate(2 ** 40, "bytes"), "1 TiB/s");
  assert.equal(volume(816754927), "778.92 MiB");
});

test("period volumes use measured deltas, skipping gaps and counter resets", async () => {
  const {trafficTotals} = await import("../frontend/src/traffic-units.ts");
  const values = [[0,100,200],[57,110,400],[121,120,660],[500,200,800],[560,0,0],[620,20,90]]
    .map(([Measured,RX,TX]) => ({Measured,Generation:1,RX,TX}));
  const points = sampleRates(values,"1h",false);
  assert.deepEqual(trafficTotals(points), {rx:40,tx:550,total:590});
  assert.deepEqual(trafficTotals(sampleRates(values,"1h",true)), {rx:550,tx:40,total:590});
  assert.deepEqual(trafficTotals(points.slice(-1)), {rx:20,tx:90,total:110});
  assert.equal(trafficTotals(points.slice(0,1)), undefined);
  assert.deepEqual(trafficTotals([{rxBytes:0,txBytes:0}]), {rx:0,tx:0,total:0});
});

test("hourly totals include the last interval and exclude the previous hour", async () => {
  const {inTrafficWindow, trafficTimeline} = await import("../frontend/src/traffic-history.ts");
  const {domain} = trafficTimeline("1h", 3600000);
  const times = Array.from({length:62}, (_, i) => i * 60000);
  const selected = times.filter(time => inTrafficWindow(time, domain));
  assert.equal(selected.length, 60);
  assert.equal(selected[0], 60000);
  assert.equal(selected.at(-1), 3600000);
});
