"use strict";

const panelBase = document.querySelector('meta[name="netaro-base"]').content;
const LANG = document.documentElement.lang;
const I18N = Object.create(null);
window.netaroTranslate = (key, values = {}) => {
  const format = I18N[LANG]?.[key];
  if (typeof format !== "string") return "";
  return format.replace(/\{([a-zA-Z0-9_]+)\}/g, (_match, field) => String(values[field] ?? ""));
};
window.netaroSession = browserSession;
window.netaroWatchMap = watchWorkspaceMap;
