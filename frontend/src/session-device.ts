// Report only what the session's User-Agent identifies. OS versions can be frozen.
const browsers: [RegExp, string][] = [
  [/Edg(?:e|A|iOS)?\/(\d+)/, "Edge"],
  [/(?:OPR|OPiOS)\/(\d+)/, "Opera"],
  [/SamsungBrowser\/(\d+)/, "Samsung Internet"],
  [/(?:Firefox|FxiOS)\/(\d+)/, "Firefox"],
  [/(?:Chrome|CriOS)\/(\d+)/, "Chrome"],
  [/Version\/(\d+(?:\.\d+)?).*Safari\//, "Safari"],
]

export function sessionDevice(agent: string) {
  let browser = ""
  for (const [pattern, name] of browsers) {
    const match = pattern.exec(agent)
    if (match) {
      browser = name + " " + match[1]
      break
    }
  }
  if (/iPad|Macintosh.*Mobile\//.test(agent))
    return { browser, os: "iPadOS", kind: "tablet" }
  if (/iPhone|iPod/.test(agent)) return { browser, os: "iOS", kind: "phone" }
  if (/Android/.test(agent))
    return {
      browser,
      os: "Android",
      kind: /Mobile/.test(agent) ? "phone" : "tablet",
    }
  const systems: [RegExp, string][] = [
    [/Windows NT/, "Windows"],
    [/CrOS/, "ChromeOS"],
    [/Macintosh|Mac OS X/, "macOS"],
    [/Linux/, "Linux"],
  ]
  const os = systems.find(([pattern]) => pattern.test(agent))?.[1] ?? ""
  return { browser, os, kind: os ? "desktop" : "unknown" }
}
