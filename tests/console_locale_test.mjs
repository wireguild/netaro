import { runInNewContext } from "node:vm";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";

const src = new URL("../frontend/src/", import.meta.url);
const { parseSync, traverse } = createRequire(new URL("../frontend/package.json", import.meta.url))("@babel/core");
const { messages, errors } = await import(new URL("catalog.ts", src));
const slots = text => Array.from(text.matchAll(/\{(\w+)\}/g), m => m[1]).sort();

test("console messages cover every tr call and preserve placeholders", () => {
  const keys = new Set();
  for (const file of readdirSync(src, { recursive: true }).filter(f => /\.tsx?$/.test(f) && !f.endsWith("-messages.ts"))) {
    const source = parseSync(readFileSync(new URL(file, src), "utf8"), {
      filename: file,
      parserOpts: { plugins: file.endsWith(".tsx") ? ["typescript", "jsx"] : ["typescript"] },
    });
    traverse(source, {
      CallExpression({ node }) {
        if (node.callee.type !== "Identifier" || node.callee.name !== "tr") return;
        const [key, ...values] = node.arguments;
        assert.equal(key?.type, "StringLiteral", file);
        keys.add(key.value);
        assert.ok(Object.hasOwn(messages, key.value), file + " " + key.value);
        assert.deepEqual(slots(key.value), values.map((_, i) => String(i)).sort(), key.value);
      },
    });
  }
  assert.deepEqual(new Set(Object.keys(messages)), keys);
  for (const [key, pair] of Object.entries(messages)) {
    assert.equal(pair.length, 2);
    for (const text of pair) {
      assert.ok(text.trim(), key);
      assert.deepEqual(slots(text), slots(key), key);
    }
  }
  const I18N = {};
  runInNewContext(readFileSync(new URL("../internal/web/ui/static/i18n/ru.js", import.meta.url), "utf8"), { I18N });
  for (const [key, [en, zh]] of Object.entries(errors)) {
    assert.equal(typeof I18N.ru[key], "string", key);
    assert.deepEqual(slots(I18N.ru[key]), slots(en), key);
    assert.ok(en.trim() && zh.trim(), key);
    assert.deepEqual(slots(zh), slots(en), key);
  }
});

test("saved locale selects the catalog without interpreting inserted values", async () => {
  const saved = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  try {
    for (const [lang, heading] of [["en","User settings"],["zh","用户设置"],["ru","Настройки пользователя"]]) {
      Object.defineProperty(globalThis, "localStorage", { configurable: true, value: { getItem: key => key === "awgr.lang" ? lang : null } });
      const { tr, locale, serverText } = await import(new URL("locale.ts?test=" + lang, src));
      assert.equal(tr("Настройки пользователя"), heading);
      assert.ok(tr("Действия: {0}", "$&{1}").includes("$&{1}"));
      if (locale !== "ru") assert.ok(serverText("err.dns_name", {name: "host.example"}).includes("host.example"));
    }
  } finally {
    if (saved) Object.defineProperty(globalThis, "localStorage", saved);
    else delete globalThis.localStorage;
  }
});

test("an explicit language overrides browser preferences, with English as fallback", async () => {
  const storage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  const browser = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  try {
    const cases = [
      ["ru", { languages: ["en-US"] }, "ru"],
      ["zh", { languages: ["ru"] }, "zh"],
      [null, { languages: ["zh-Hans-CN", "en"] }, "zh"],
      [null, { languages: ["de-DE", "RU-ru", "en"] }, "ru"],
      ["unknown", { language: "zh-CN" }, "zh"],
      [null, { languages: ["es", "de"] }, "en"],
      [null, undefined, "en"],
      ["blocked", { languages: [], language: "ru-RU" }, "ru"],
    ];
    for (const [index, [preference, navigator, expected]] of cases.entries()) {
      Object.defineProperty(globalThis, "navigator", { configurable: true, value: navigator });
      Object.defineProperty(globalThis, "localStorage", {
        configurable: true,
        value: { getItem(key) {
          if (preference === "blocked") throw new Error("storage denied");
          return key === "awgr.lang" ? preference : null;
        } },
      });
      const { locale } = await import(new URL("locale.ts?preference=" + index, src));
      assert.equal(locale, expected, "case " + index);
    }
  } finally {
    if (storage) Object.defineProperty(globalThis, "localStorage", storage);
    else delete globalThis.localStorage;
    if (browser) Object.defineProperty(globalThis, "navigator", browser);
    else delete globalThis.navigator;
  }
});
