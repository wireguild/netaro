export function utcInput(seconds: number) {
  const at = new Date(seconds * 1000)
  return seconds && Number.isFinite(at.getTime())
    ? at.toISOString().slice(0, -5)
    : ""
}

// datetime-local carries no offset. Its wall clock is always UTC in the panel.
export function utcSeconds(value: string) {
  const ms = Date.parse(value + "Z")
  if (!Number.isFinite(ms) || ms < 1000)
    throw new RangeError("Invalid UTC date")
  return Math.floor(ms / 1000)
}

// Treat timestamps without an offset as UTC. Keep explicit offsets intact.
export function utcMillis(value: string) {
  const iso = value.trim()
  if (/^\d{4}-\d{2}-\d{2}$/.test(iso)) return Date.parse(iso)
  if (!/^\d{4}-\d{2}-\d{2}[T ]/i.test(iso)) return NaN
  const zoned = /Z$|[+-]\d{2}:?\d{2}$/i.test(iso)
  return Date.parse(iso.replace(" ", "T") + (zoned ? "" : "Z"))
}
