import assert from "node:assert/strict";
import { test } from "node:test";
import { parseBackupJSON } from "../frontend/src/backup-json.ts";

test("backup download, preview and restore preserve nested number precision", () => {
  const raw = '{"format":"netaro-backup","created":1770000000,"state":{"limits":[9007199254740993,0.1234567890123456789,1e400,"9007199254740993"]}}';
  const downloaded = JSON.stringify(parseBackupJSON(raw));
  assert.equal(downloaded, raw);
  for (const backup of [parseBackupJSON(downloaded), parseBackupJSON('{"backup":' + raw + '}').backup]) {
    assert.equal(backup.created, 1770000000);
    assert.equal(JSON.stringify({ backup, server: false }), '{"backup":' + raw + ',"server":false}');
  }
  assert.throws(() => parseBackupJSON(raw + " {}"), SyntaxError);
});

test("a browser without raw JSON support must not silently round a large ID", (t) => {
  const rawJSON = JSON.rawJSON;
  t.after(() => { JSON.rawJSON = rawJSON; });
  JSON.rawJSON = undefined;
  assert.throws(() => parseBackupJSON('{"id":9007199254740993}'), RangeError);
  assert.deepEqual(parseBackupJSON('{"created":1770000000.123}'), { created: 1770000000.123 });
});
