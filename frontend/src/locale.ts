export const languages = { ru: "Русский", en: "English", zh: "简体中文" }
type Locale = keyof typeof languages

function preferredLocale(): Locale {
  try {
    const value = localStorage.getItem("awgr.lang")
    if (value === "ru" || value === "en" || value === "zh") return value
  } catch {
    // Storage may be disabled. Continue with the browser's preferences.
  }
  if (typeof document !== "undefined" && document.documentElement.lang === "ru")
    return "ru"
  const browser = globalThis.navigator
  const preferences = browser?.languages?.length
    ? browser.languages
    : [browser?.language]
  for (const tag of preferences) {
    const language = tag?.split("-")[0]?.toLowerCase()
    if (language === "ru" || language === "en" || language === "zh")
      return language
  }
  return "en"
}

const requested = preferredLocale()
// Navigation and form definitions use translated text at module initialization.
// The picker reloads the same route, so the active locale is constant per page.
const catalog =
  requested === "ru"
    ? undefined
    : await import("./catalog.ts").catch(() => undefined)
export const locale: Locale = catalog ? requested : "ru"
export const languageError = requested !== locale
const column = locale === "zh" ? 1 : 0

export function tr(key: string, ...args: unknown[]) {
  const format = catalog?.messages[key]?.[column] ?? key
  return args.length
    ? format.replace(/\{(\d+)\}/g, (_, i) => String(args[Number(i)] ?? ""))
    : format
}

export function serverText(key: string, values: Record<string, unknown>) {
  if (locale === "ru") return window.netaroTranslate?.(key, values)
  return catalog?.errors[key]?.[column]?.replace(/\{(\w+)\}/g, (_, name) =>
    String(values[name] ?? "")
  )
}

export const clockKey = "netaro-clock"
function preferredClock() {
  try {
    const clock = localStorage.getItem(clockKey)
    if (clock === "h12" || clock === "h23") return clock
  } catch {
    // Use locale defaults if browser storage is unavailable.
  }
}
export const hourCycle = preferredClock()

export function fullTimestamp(milliseconds: number) {
  return new Date(milliseconds).toLocaleString(locale, {
    timeZone: "UTC",
    hourCycle,
  })
}
