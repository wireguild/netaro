export function utcInput(seconds: number) {
  const at = new Date(seconds * 1000)
  return seconds && Number.isFinite(at.getTime())
    ? at.toISOString().slice(0, -5)
    : ""
}

export function exactSeconds(v: number, raw?: string) {
  return typeof raw === "string" &&
    /^[1-9]\d{0,18}$/.test(raw) &&
    Number(raw) === v
    ? raw
    : undefined
}

export function accessDate(
  v: number,
  exact?: string,
  format?: (seconds: number) => string
) {
  if (!v) return "—"
  const value = utcInput(v)
  if (value) return (format ? format(v) : value.replace("T", " ")) + " UTC"
  return (
    "Unix " +
    (Number.isSafeInteger(v) ? v : (exactSeconds(v, exact) ?? "≈" + v))
  )
}

// Date.parse can roll an impossible day into the next month. Check the
// calendar date before applying an offset that might change the UTC day.
function validDay(value: string) {
  const day = /^(?:\d{4}|[+-]\d{6})-\d{2}-\d{2}/.exec(value)?.[0]
  if (!day) return false
  const date = new Date(day)
  return Number.isFinite(date.getTime()) && date.toISOString().startsWith(day)
}

// datetime-local carries no offset. Its wall clock is always UTC in the panel.
export function utcSeconds(value: string) {
  const ms = Date.parse(value + "Z")
  if (!Number.isFinite(ms) || ms < 1000 || !validDay(value))
    throw new RangeError("Invalid UTC date")
  return Math.floor(ms / 1000)
}

// Treat timestamps without an offset as UTC. Keep explicit offsets intact.
export function utcMillis(value: string) {
  const iso = value.trim()
  if (!validDay(iso)) return NaN
  if (/^\d{4}-\d{2}-\d{2}$/.test(iso)) return Date.parse(iso)
  if (!/^\d{4}-\d{2}-\d{2}[T ]/i.test(iso)) return NaN
  const zoned = /Z$|[+-]\d{2}:?\d{2}$/i.test(iso)
  return Date.parse(iso.replace(" ", "T") + (zoned ? "" : "Z"))
}
