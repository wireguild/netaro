// Retain numeric tokens that would change in a JSON.parse/stringify round trip.
// Preview fields like the creation timestamp remain ordinary numbers.
export function parseBackupJSON(text: string): unknown {
  const json = JSON as JSON & { rawJSON?: (source: string) => unknown }
  return JSON.parse(
    text,
    (_key, value: unknown, context?: { source?: string }) => {
      if (typeof value !== "number") return value
      const source = context?.source
      if (source === String(value)) return value
      if (source && json.rawJSON) return json.rawJSON(source)
      if (
        source ||
        !Number.isFinite(value) ||
        (Number.isInteger(value) && !Number.isSafeInteger(value))
      )
        throw new RangeError("Cannot preserve backup number precision")
      return value
    }
  )
}
