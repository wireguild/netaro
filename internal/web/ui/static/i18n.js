"use strict";
/* Missing translations fall back to English.
   Intl.PluralRules selects a form from {one, few, many, other}. */

const LANGS = {
  en: { name: "English", dir: "ltr" },
  ru: { name: "Русский", dir: "ltr" },
  zh: { name: "中文", dir: "ltr" },
};

const I18N = Object.create(null);
const languageScriptBase = document.currentScript.src;
const languageLoads = new Map();

function loadLanguage(language) {
  if (!Object.hasOwn(LANGS, language) || I18N[language]) return Promise.resolve();
  if (!languageLoads.has(language)) {
    const script = document.createElement("script");
    script.src = new URL("i18n/" + language + ".js", languageScriptBase).href;
    const ready = new Promise((resolve, reject) => {
      script.addEventListener("load", resolve, { once: true });
      script.addEventListener("error", () => {
        languageLoads.delete(language);
        script.remove();
        reject(new Error("Could not load translations"));
      }, { once: true });
    });
    languageLoads.set(language, ready);
    document.head.append(script);
  }
  return languageLoads.get(language);
}

/* ======================================================================= API */
/* Try the saved preference, then the browser languages, then English. */
const LANG_KEY = "awgr.lang";
let LANG = (() => {
  try {
    const saved = localStorage.getItem(LANG_KEY);
    if (Object.hasOwn(LANGS, saved)) return saved;
  } catch { /* Storage is unavailable. */ }
  const browser = globalThis.navigator;
  const tags = browser?.languages?.length ? browser.languages : [browser?.language];
  for (const tag of tags) {
    const lang = tag?.split("-")[0]?.toLowerCase();
    if (Object.hasOwn(LANGS, lang)) return lang;
  }
  return "en";
})();

function setLang(l, chosenByUser = false) {
  LANG = Object.hasOwn(LANGS, l) ? l : "en";
  if (chosenByUser) {
    try {
      localStorage.setItem(LANG_KEY, LANG);
    } catch { /* Storage is unavailable. */ }
  }
  document.documentElement.lang = LANG;
  document.documentElement.dir = LANGS[LANG].dir;
}
setLang(LANG);

const _plural = {};
function _pick(v, n) {
  if (typeof v === "string") return v;
  const pr = _plural[LANG] || (_plural[LANG] = new Intl.PluralRules(LANG));
  return v[pr.select(n)] ?? v.other ?? v.many ?? v.one;
}
const _numFmt = {};    // Reuse one formatter per locale across large lists.
function fmtNum(n) { return (_numFmt[LANG] || (_numFmt[LANG] = new Intl.NumberFormat(LANG))).format(Number(n)); }

/* Separators for lists, phrases and links. */
const SEP = {
  list: { zh: "、" }, phrase: { zh: "，" }, refs: { zh: "；" },
};
function sep(kind) { return SEP[kind][LANG] ?? (kind === "refs" ? "; " : ", "); }
/* Isolate names and IP addresses so they keep their order in right-to-left text. */
function _iso(x) { return LANGS[LANG].dir === "rtl" ? "\u2068" + x + "\u2069" : x; }

function esc(v) {
  return String(v ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function isWordChar(c) {
  return c >= "a" && c <= "z" || c >= "A" && c <= "Z" || c >= "0" && c <= "9" || c === "_";
}

function _fill(s, params, wrap) {
  let result = "";
  let pos = 0;
  for (let start = s.indexOf("{"); start !== -1; start = s.indexOf("{", start)) {
    let end = start + 1;
    while (end < s.length && isWordChar(s[end])) end++;
    if (end > start + 1 && s[end] === "}") {
      const k = s.slice(start + 1, end);
      result += s.slice(pos, start);
      if (k === "n" && "n" in params) result += wrap(params.nText ?? fmtNum(params.n), true);
      else result += k in params ? wrap(params[k], false) : s.slice(start, end + 1);
      pos = end + 1;
    }
    start = end;
  }
  return result + s.slice(pos);
}
/** Return plain text. n selects the plural form and nText controls how the number appears. */
function t(key, params = {}) {
  const v = I18N[LANG]?.[key] ?? I18N.en?.[key] ?? key;
  return _fill(_pick(v, params.n ?? 0), params, (x, isNum) => (isNum ? String(x) : _iso(String(x))));
}
/** Escape the translated text and insert the supplied parameters as HTML. */
function th(key, params = {}) {
  const v = I18N[LANG]?.[key] ?? I18N.en?.[key] ?? key;
  return _fill(esc(_pick(v, params.n ?? 0)), params, (x, isNum) => (isNum ? esc(x) : String(x)));
}
