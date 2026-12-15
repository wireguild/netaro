"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");
const { createContext, runInContext } = require("node:vm");

function openProfiles(storage, languages = []) {
  const title = { textContent: "Link unavailable", dataset: { ru: "Ссылка недоступна", zh: "链接不可用" } };
  const picker = { hidden: true };
  const select = { addEventListener(event, callback) { this[event] = callback; } };
  const document = {
    currentScript: { src: "https://example.test/s/assets/i18n.js" },
    documentElement: { classList: { toggle() {} } },
    addEventListener(event, callback) { this[event] = callback; },
    getElementById(id) { return { "language-picker": picker, "lang-top": select }[id]; },
    querySelectorAll(selector) { return selector === "[data-ru][data-zh]" ? [title] : []; },
    querySelector(selector) { return selector === "h1" ? title : null; },
  };
  const context = createContext({
    localStorage: storage, document, navigator: { languages },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
  });
  for (const name of ["i18n.js", "profiles-theme.js"]) {
    runInContext(readFileSync(resolve(__dirname, "../internal/web/ui/static", name), "utf8"), context);
  }
  document.DOMContentLoaded();
  assert.equal(picker.hidden, false);
  return { select, document, title };
}

test("profile errors respect the shared language, including explicitly selected English", () => {
  const saved = new Map([["awgr.lang", "ru"]]);
  const storage = { getItem: key => saved.get(key), setItem: (key, value) => saved.set(key, value) };
  const { select, document, title } = openProfiles(storage);
  assert.equal(select.value, "ru");
  assert.equal(title.textContent, "Ссылка недоступна");
  for (const [language, text] of [["zh", "链接不可用"], ["en", "Link unavailable"]]) {
    select.value = language;
    select.change();
    assert.equal(document.documentElement.lang, language);
    assert.equal(document.title, text + " · Netaro");
    assert.equal(saved.get("awgr.lang"), language);
    assert.equal(openProfiles(storage).title.textContent, text);
  }
});

test("profile language changes still work without storage", () => {
  const { select, title } = openProfiles(undefined);
  assert.equal(select.value, "en");
  select.value = "ru";
  select.change();
  assert.equal(title.textContent, "Ссылка недоступна");
});

test("profile pages use the first supported browser language unless explicitly overridden", () => {
  assert.equal(openProfiles(undefined, ["de", "zh-CN"]).select.value, "zh");
  assert.equal(openProfiles(undefined, ["fr"]).select.value, "en");
  assert.equal(openProfiles({ getItem: () => "ru" }, ["en-US"]).select.value, "ru");
});
