// The key identifies a boundary across live updates. The index is only a
// lookup hint for unchanged tables and must always match the key.
export type RowCursor = { key: string; hint: number; before: boolean }

export function isRowCursor(value: unknown): value is RowCursor {
  return (
    typeof value === "object" &&
    value !== null &&
    "key" in value &&
    typeof value.key === "string" &&
    "hint" in value &&
    typeof value.hint === "number" &&
    Number.isSafeInteger(value.hint) &&
    value.hint >= 0 &&
    "before" in value &&
    typeof value.before === "boolean"
  )
}

export const tablePageSize = 30

export function tablePage<T>(
  entries: T[],
  keyOf: (row: T) => string,
  cursor?: RowCursor
) {
  const size = tablePageSize
  let first = 0
  let end = size
  if (cursor && entries.length > size) {
    const { key, hint } = cursor
    const hinted = entries[hint]
    const index =
      hinted !== undefined && keyOf(hinted) === key
        ? hint
        : entries.findIndex((row) => keyOf(row) === key)
    if (cursor.before && index > 0) {
      end = index
      first = Math.max(0, end - size)
    } else if (index >= 0) {
      first = index
      end = first + size
    }
  }
  const at = (hint: number, before: boolean) => {
    const row = entries[hint]
    return row === undefined ? undefined : { key: keyOf(row), hint, before }
  }
  return {
    visible: entries.slice(first, end),
    previous: first > 0 ? at(first, true) : undefined,
    next: end < entries.length ? at(end, false) : undefined,
  }
}
