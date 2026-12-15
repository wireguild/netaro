type Row = Record<string, unknown>

export function subscriptionSourceKey(value: unknown, addresses: Row = {}) {
  if (typeof value !== "string") return ""
  return value
    .split("\n")
    .map((line) => line.trim())
    .filter(
      (line) => line && !/^(?:hours|via)\s/.test(line) && !line.startsWith("#")
    )
    .map((line) =>
      line
        .replace(/ @([a-zA-Z]+)$/, (original, key: string) =>
          typeof addresses[key] === "string" ? " " + addresses[key] : original
        )
        .replace(/\s+/g, " ")
    )
    .sort()
    .join("\n")
}

export function catalogSubscriptionMatches(
  list: Row,
  source: string,
  addresses: Row = {},
  fingerprint?: string
) {
  if (list.kind !== "subscription") return false
  if (typeof list.source === "string")
    return (
      subscriptionSourceKey(list.source) ===
      subscriptionSourceKey(source, addresses)
    )
  return Boolean(fingerprint && list.sourceFingerprint === fingerprint)
}

export async function subscriptionFingerprint(
  source: string,
  addresses: Row = {}
) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(subscriptionSourceKey(source, addresses))
  )
  return Array.from(new Uint8Array(hash), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("")
}
