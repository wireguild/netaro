export function reorderRuleIds(
  order: string[],
  source: string,
  target: string
) {
  const from = order.indexOf(source)
  const to = order.indexOf(target)
  if (from < 0 || to < 0 || new Set(order).size !== order.length) return null
  const next = [...order]
  next.splice(to, 0, ...next.splice(from, 1))
  return next
}
