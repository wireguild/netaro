import assert from "node:assert/strict";
import { test } from "node:test";

globalThis.localStorage = { getItem: key => key === "awgr.lang" ? "ru" : null };
const { listError } = await import("../frontend/src/list-error.ts");

test("list failures distinguish the upstream status from the panel status", async () => {
  const response = Response.json({ code: "list.http", line: 2, status: 404 }, { status: 409 });
  assert.equal(await listError(response), "Строка 2. Источник вернул HTTP 404.");
  assert.match(await listError(Response.json({ code: "list.timeout", line: 1 })), /^Строка 1. Истекло время загрузки/);
});

test("unknown panel responses do not expose raw error details", async () => {
  for (const body of ["private text", '{"code":"unknown","message":"private text"}']) {
    assert.equal(await listError(new Response(body, { status: 502 })), "Панель отклонила запрос списка (HTTP 502).");
  }
});
