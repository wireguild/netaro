import assert from "node:assert/strict";
import { test } from "node:test";
import { tablePage } from "../frontend/src/table-page.ts";

const rows = Array.from({ length: 65 }, (_, id) => ({ id }));
const key = (row) => String(row.id);

test("cursor navigation visits every row once and supports going back", () => {
  const a = tablePage(rows, key);
  const b = tablePage(rows, key, a.next);
  const c = tablePage(rows, key, b.next);
  assert.deepEqual([...a.visible, ...b.visible, ...c.visible], rows);
  assert.equal(a.previous, undefined);
  assert.equal(c.next, undefined);
  assert.deepEqual(tablePage(rows, key, c.previous).visible, b.visible);
});

test("insertion before the cursor keeps the visible row and a missing key resets the page", () => {
  const cursor = tablePage(rows, key).next;
  const updated = [{ id: -1 }, ...rows];
  assert.equal(tablePage(updated, key, cursor).visible[0].id, 30);
  const removed = rows.filter((row) => row.id !== 30);
  assert.equal(tablePage(removed, key, cursor).visible[0].id, 0);
  assert.deepEqual(tablePage([], key, cursor).visible, []);
});

test("going back across a new first row never duplicates the preceding page", () => {
  const updated = [{ id: -1 }, ...rows];
  const second = tablePage(updated, key, tablePage(rows, key).next);
  const previous = tablePage(updated, key, second.previous);
  const head = tablePage(updated, key, previous.previous);
  assert.deepEqual(head.visible, [{ id: -1 }]);
  assert.deepEqual(tablePage(updated, key, head.next).visible, previous.visible);
});
